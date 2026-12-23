package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/talkincode/sshx/internal/android"
)

func parseAndroidUI(c *androidCommand, words []string, take func(string) string) error {
	c.Package = take("--package")
	u := &android.UIRequest{}
	c.UI = u
	if c.Action == "tap" || c.Action == "input" || c.Action == "wait" {
		u.ID, u.Desc, u.Class = take("--id"), take("--desc"), take("--class")
		if c.Action != "input" {
			u.Text = take("--text")
		}
		for _, s := range []string{u.ID, u.Desc, u.Class, u.Text} {
			if !utf8.ValidString(s) || len(s) > android.MaxUIInput {
				return errors.New("invalid or oversized selector")
			}
		}
	}
	selector := u.ID != "" || u.Text != "" || u.Desc != "" || u.Class != ""
	if len(words) > 0 {
		if (c.Action != "tap" && c.Action != "swipe") || selector {
			return errors.New("unexpected coordinates or extra arguments")
		}
		for _, w := range words {
			n, err := strconv.Atoi(w)
			if err != nil || n < 0 || n > 65535 {
				return errors.New("coordinates must be integers in 0..65535")
			}
			u.Points = append(u.Points, n)
		}
	}
	switch c.Action {
	case "tap":
		if !selector && len(words) != 2 {
			return errors.New("tap requires X Y or a selector")
		}
	case "input":
		value := take("--text")
		sources := 0
		for _, chosen := range []bool{c.Stdin, c.Clear, value != ""} {
			if chosen {
				sources++
			}
		}
		if sources != 1 {
			return errors.New("input requires exactly one of --text=VALUE, --stdin or --clear")
		}
		if value != "" {
			v, err := android.ReadUIInput(strings.NewReader(value))
			if err != nil {
				return err
			}
			u.Value = v
		}
	case "swipe":
		u.Direction = take("--direction")
		switch u.Direction {
		case "":
			if len(words) != 4 || (u.Points[0] == u.Points[2] && u.Points[1] == u.Points[3]) {
				return errors.New("swipe requires two distinct points or --direction")
			}
		case "up", "down", "left", "right":
			if len(words) > 0 {
				return errors.New("use either --direction or coordinates")
			}
		default:
			return errors.New("invalid swipe direction")
		}
		d := 350 * time.Millisecond
		if v := take("--duration"); v != "" {
			var err error
			d, err = time.ParseDuration(v)
			if err != nil || d < 50*time.Millisecond || d > 10*time.Second {
				return errors.New("swipe duration must be 50ms..10s")
			}
		}
		if d >= c.Timeout {
			return errors.New("timeout must exceed swipe duration")
		}
		u.DurationMS = d.Milliseconds()
	case "wait":
		u.State = take("--state")
		switch u.State {
		case "":
			u.State = "present"
		case "present", "gone", "enabled", "disabled", "focused", "checked", "unchecked", "selected":
		default:
			return errors.New("invalid wait state")
		}
		if !selector && (u.State != "present" || c.Package == "") {
			return errors.New("wait requires a selector or --package for foreground presence")
		}
		u.TimeoutMS = c.Timeout.Milliseconds()
		u.IntervalMS = 250
		if v := take("--interval"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < 50*time.Millisecond || d > 10*time.Second {
				return errors.New("wait interval must be 50ms..10s")
			}
			u.IntervalMS = d.Milliseconds()
		}
	}
	return nil
}

// Quote device-controlled strings so labels cannot emit terminal commands.
func printAndroidTree(w io.Writer, nodes []android.UINode) error {
	for _, n := range nodes {
		var line strings.Builder
		fmt.Fprintf(&line, "%s%d %q %v", strings.Repeat("  ", min(96, max(0, n.Depth))), n.Index, n.Class, n.Bounds)
		if n.Depth == 0 {
			fmt.Fprintf(&line, " package=%q", n.Package)
		}
		if n.ResourceID != "" {
			fmt.Fprintf(&line, " id=%q", n.ResourceID)
		}
		if n.Text != "" {
			fmt.Fprintf(&line, " text=%q", n.Text)
		}
		if n.Description != "" {
			fmt.Fprintf(&line, " desc=%q", n.Description)
		}
		for _, flag := range []struct {
			name string
			on   bool
		}{
			{"hidden", !n.Visible}, {"disabled", !n.Enabled},
			{"clickable", n.Clickable}, {"editable", n.Editable},
			{"focused", n.Focused}, {"scrollable", n.Scrollable},
			{"password", n.Password}, {"selected", n.Selected},
			{"checked", n.Checked}, {"unchecked", n.Checkable && !n.Checked},
		} {
			if flag.on {
				line.WriteString(" " + flag.name)
			}
		}
		if _, err := fmt.Fprintln(w, line.String()); err != nil {
			return err
		}
	}
	return nil
}

// A pipe producer can stall without closing stdout. The one-shot CLI must
// still honor its deadline before starting adb.
func readAndroidStdin(ctx context.Context, in io.Reader) (string, error) {
	type result struct {
		value string
		err   error
	}
	done := make(chan result, 1)
	go func() { v, err := android.ReadUIInput(in); done <- result{v, err} }()
	select {
	case r := <-done:
		return r.value, r.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}
