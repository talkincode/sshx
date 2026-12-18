package sqlsafe

import "strings"

// streamLockedBackup keeps one client alive (and its transaction/locks held)
// while the host writes the preimage. Mutation SQL is sent only after the
// entire framed backup has been written successfully. Disconnect or write
// failure closes the input without ever sending the mutation.
func streamLockedBackup(client, prelude, mutation, path string, p *Protocol) string {
	return lockedBackup(client, prelude, mutation, path, "", p)
}

func lockedBackup(client, prelude, mutation, path, backupReader string, p *Protocol) string {
	if strings.HasPrefix(path, "-") {
		path = "./" + path // keep a relative path from becoming a command option
	}
	prepareDir := ""
	if i := strings.LastIndex(path, "/"); i > 0 {
		dir := maybeQuote(path[:i])
		prepareDir = "{ mkdir -p " + dir + " && chmod 700 " + dir + "; } || fail_sqlx_backup directory_failed; "
	}
	work := path + ".stream-" + p.Token
	in := maybeQuote(work + "/input")
	out := maybeQuote(work + "/output")
	begin := p.frame("copy", "begin")
	end := p.frame("copy", "end")
	sink := maybeQuote(path)
	afterCopy := ""
	if backupReader != "" {
		sink = "/dev/null"
		afterCopy = "[ ! -e " + maybeQuote(path) + " ] && [ ! -L " + maybeQuote(path) + " ] && " +
			backupReader + " " + shellQuote(".backup "+path) +
			" || { close_sqlx_client; fail_sqlx_backup write_failed; }; "
	}
	// Redirect on a function call, not on exec: a failed redirection on the
	// POSIX shell's special exec builtin can exit without reporting a frame.
	return "umask 077; fail_sqlx_backup() { printf '%s%s\\n' " + shellQuote(p.prefix()+"backup|") + " \"$1\"; exit 1; }; " +
		prepareDir +
		"mkdir " + maybeQuote(work) + " || fail_sqlx_backup workspace_failed; " +
		"cleanup_sqlx_stream() { rm -f " + in + " " + out + "; rmdir " + maybeQuote(work) + "; }; " +
		"trap cleanup_sqlx_stream EXIT; trap 'exit 1' HUP INT TERM; " +
		"mkfifo " + in + " " + out + " || fail_sqlx_backup workspace_failed; " +
		client + " < " + in + " > " + out + " & sql_pid=$!; " +
		"exec 3> " + in + "; exec 4< " + out + "; " +
		"close_sqlx_client() { exec 3>&-; cat <&4 >/dev/null; wait \"$sql_pid\"; sql_status=$?; }; " +
		"capture_sqlx_backup() { capture_open=1; printf '%s' " + shellQuote(prelude) + " >&3 || return 1; " +
		"copying=0; end_seen=0; " +
		"while IFS= read -r line <&4; do " +
		"if [ \"$line\" = " + shellQuote(begin) + " ] && [ \"$copying\" -eq 0 ]; then copying=1; " +
		"elif [ \"$line\" = " + shellQuote(end) + " ] && [ \"$copying\" -eq 1 ]; then end_seen=1; break; " +
		"elif [ \"$copying\" -eq 1 ]; then printf '%s\\n' \"$line\" >&5 || { write_failed=1; return 1; }; " +
		"else printf '%s\\n' \"$line\"; fi; done; [ \"$end_seen\" -eq 1 ]; }; " +
		"set -C; capture_open=0; write_failed=0; if ! capture_sqlx_backup 5> " + sink + "; then close_sqlx_client; " +
		"if [ \"$capture_open\" -eq 0 ] || [ \"$write_failed\" -ne 0 ]; then fail_sqlx_backup write_failed; fi; " +
		"[ \"$sql_status\" -ne 0 ] && exit \"$sql_status\"; exit 1; fi; " +
		afterCopy +
		"printf '%s\\n' " + shellQuote(p.frame("backup", "ready")) + "; " +
		"printf '%s' " + shellQuote(mutation) + " >&3 || { close_sqlx_client; exit 1; }; " +
		"exec 3>&-; cat <&4; output_status=$?; wait \"$sql_pid\"; sql_status=$?; " +
		"if [ \"$sql_status\" -ne 0 ]; then exit \"$sql_status\"; fi; exit \"$output_status\""
}

// lockedSQLiteFileBackup holds BEGIN IMMEDIATE in the mutation client. SQLite's
// backup API cannot read that same connection's active write transaction, so a
// second read-only connection copies the file while the first excludes writers.
func lockedSQLiteFileBackup(client, reader, prelude, mutation, path string, p *Protocol) string {
	return lockedBackup(client, prelude, mutation, path, reader, p)
}
