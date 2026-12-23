package sshclient

import (
	"context"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

const (
	DefaultSSHPort    = "22"
	DefaultSSHUser    = "master"
	DefaultSudoKey    = "master"
	DefaultTimeout    = 30 * time.Second
	SudoPrompt        = "[sudo] password"
	PasswordPromptEnd = ": "
)

// AuthMethod indicates which authentication mechanism was used for the SSH connection.
type AuthMethod string

const (
	AuthMethodUnknown          AuthMethod = "unknown"
	AuthMethodKey              AuthMethod = "key"
	AuthMethodPassword         AuthMethod = "password"
	AuthMethodPasswordFallback AuthMethod = "password-fallback"
)

// Config represents SSH configuration properties for connecting to remote hosts.
type Config struct {
	ConsoleAction string
	AndroidAction string
	// Context owns the complete transport lifetime. Nil means Background.
	Context          context.Context
	HostTimeout      time.Duration
	GlobalTimeout    time.Duration
	ExpectPlan       string
	PlanHash         string
	ExecutionID      string
	Risk             string
	MaxFailures      int
	AuditExecutionID string
	// KnownHostsData, when nonnil, is the admitted immutable trust snapshot.
	KnownHostsData         []byte
	ExpectedKeyFingerprint string
	// PreparedPayload distinguishes an admitted empty payload from legacy I/O.
	PreparedPayload     []byte
	TransferSource      *Config
	TransferDestination *Config
	Host                string
	Port                string
	User                string
	UserSet             bool
	Password            string
	PasswordSource      func() (string, error)
	SudoPassword        string
	SudoPasswordSource  func() (string, error)
	KeyPath             string
	UseKeyAuth          bool
	SudoKey             string
	SudoKeyConfigured   bool
	// SudoKeySet is true when -pk/--password-key/--sudo-password-key was
	// present on the command line, including an explicit empty value.
	// Host inventory must persist the key only when this is set; the
	// runtime default "master" is an execution fallback, not inventory.
	SudoKeySet  bool
	Command     string
	Mode        string
	DialTimeout time.Duration
	// Timeout bounds the execution of a single remote command. Zero means no
	// command timeout (the dial timeout still applies).
	Timeout time.Duration
	// JSONOutput emits a single structured JSON result instead of streaming
	// human-readable output. It implies clean, separated stdout/stderr capture.
	JSONOutput bool
	// UsePTY requests a pseudo-terminal for command execution. It is off by
	// default because a PTY merges stderr into stdout and injects terminal
	// control characters; it is ignored in JSON/capture mode.
	UsePTY bool
	// DryRun emits a local execution plan without connecting, executing, reading
	// keyring secrets, or mutating local/remote state.
	DryRun bool
	// AuditEnabled controls whether sshx writes a local structured audit event.
	AuditEnabled bool
	// AuditOutput overrides the directory where audit JSONL files are written.
	AuditOutput string

	SafetyCheck bool
	Force       bool
	// AcceptUnknownHost controls whether sshx will automatically add
	// previously unseen host keys to the user's known_hosts file.
	AcceptUnknownHost bool
	// AllowInsecureHostKey controls whether sshx may fall back to
	// ssh.InsecureIgnoreHostKey (legacy behavior). Disabled by default.
	AllowInsecureHostKey bool
	// KnownHostsPath allows overriding the path to the known_hosts file.
	KnownHostsPath string

	SftpAction       string
	LocalPath        string
	RemotePath       string
	AllowNonAtomic   bool
	TransferProgress func(phase string, bytes, total int64)

	// Server-to-server transfer fields (Mode == "transfer").
	TransferSrcHost string
	TransferSrcPath string
	TransferDstHost string
	TransferDstPath string

	PasswordAction string
	PasswordKey    string
	PasswordValue  string

	// Host management fields
	HostAction      string
	HostName        string
	HostDescription string
	HostType        string
	// HostImportNames is a comma-separated list of ssh_config aliases to
	// import non-interactively (HostAction == "import"). Empty means
	// interactive selection.
	HostImportNames string
	// SSHConfigPath overrides the OpenSSH client config file read by
	// --host-import (default ~/.ssh/config).
	SSHConfigPath string

	// Plugin lifecycle fields (Mode == "plugin").
	PluginAction    string
	PluginID        string
	PluginRunner    string
	PluginPlatform  string
	PluginPrivilege string
	PluginTemplate  string
	PluginFixture   string
	// PluginSource is the install positional: the local plugin directory that
	// `sshx plugin install` publishes into the runtime plugin root.
	PluginSource string
	// PluginTrust trusts the installed digest in the same install step.
	PluginTrust   bool
	PluginReplace bool

	// Agent skill lifecycle fields (Mode == "skill").
	SkillAction string
	SkillDir    string

	// Inspection fields (Mode == "inspect").
	InspectCapability  string
	InspectCacheMode   string
	InspectRefresh     bool
	InspectMaxAge      time.Duration
	InspectAllowStale  bool
	InspectUseSudo     bool
	HostKeyFingerprint string
	ArgumentError      string
	ReportedErrorKind  string
	ReportedError      string

	// Run-mode execution contract fields (Mode == "run").
	RequestID      string
	RunTargets     []string
	RunGroups      []string
	RunTags        map[string]string
	RunAllHosts    bool
	RunAddress     string
	RunActionKind  string
	RunIntent      string
	RunUseSudo     bool
	RunConcurrency int
	FailureMode    string
	BypassReason   string
	ScriptFile     string
	ScriptArgs     []string
	RunStdinFile   string
	ScriptStdin    bool
	// ScriptShell overrides the interpreter used for --script-file /
	// --script-stdin payloads. Empty means: follow the payload's shebang, or
	// fall back to sh.
	ScriptShell     string
	JSONLOutput     bool
	MaxOutputBytes  int
	MaxPayloadBytes int
	SSHPasswordKey  string

	// Docker image push and Compose deployment fields (Mode == "docker").
	DockerAction   string
	DockerImage    string
	DockerImageID  string
	DockerCompose  string
	DockerService  string
	DockerImageVar string
	DockerCompress string
	DockerWait     time.Duration
	DockerUseSudo  bool

	// Guarded SQL execution fields (Mode == "sql").
	SQLStatement string
	// SQLStatementFile is a local file holding the statement, used when no
	// positional statement is given (--statement-file=PATH).
	SQLStatementFile string
	// SQLEngine names the database engine: "postgres" (default) or "sqlite".
	SQLRows     bool
	SQLEngine   string
	SQLDatabase string
	// SQLFile is the --db-file path for --engine=sqlite. Copied into
	// SQLDatabase after validation so JSON/audit keep a single identity field.
	SQLFile string
	// SQLUser is the database role (-U), distinct from the SSH user.
	SQLUser string
	// SQLHost/SQLPort locate the database as seen from the remote host.
	// SQLHost defaults to the local socket, or 127.0.0.1 when a password key
	// is used (password auth implies TCP).
	SQLHost string
	SQLPort string
	// SQLPasswordKey names the keyring entry holding the database password.
	// The secret is delivered on the remote command's stdin, never in argv.
	SQLPasswordKey string
	// SQLRowThreshold switches from a row-level CSV snapshot to a full table
	// dump when the EXPLAIN row estimate exceeds it (0 = package default).
	SQLRowThreshold int64
	// SQLAllowFullTable permits UPDATE/DELETE without a top-level WHERE.
	SQLAllowFullTable bool
	// SQLAllowFullTableBackup permits whole-table before-images for a
	// row-filtered mutation when sshx cannot safely reproduce the selected rows.
	SQLAllowFullTableBackup bool
	// SQLNoBackup skips pre-change backups; requires Force.
	SQLNoBackup bool
	// SQLExplainOnly stops after the remote EXPLAIN gate.
	SQLExplainOnly bool
	// SQLBackupDir overrides the remote backup directory.
	SQLBackupDir string
	// SQLDockerContainer runs psql inside this container via
	// `docker exec -i` for databases deployed with Docker.
	SQLDockerContainer string
	// SQLCredFrom resolves database credentials on the remote host instead of
	// the local keyring: "docker:<container>" or "env-file:<path>".
	SQLCredFrom string
	// SQLCredCacheTTL keeps remotely resolved credentials reusable in the OS
	// keyring for this duration (0 = caching disabled).
	SQLCredCacheTTL time.Duration
	// SQLCredRefresh forces re-resolution, replacing any cached entry.
	SQLCredRefresh bool
	// SQLUseSudo runs the remote database client via sudo -S. Use it when the
	// SSH user cannot read or write the database file (typical for service-
	// owned SQLite). The sudo password is delivered on stdin ahead of SQL.
	SQLUseSudo bool

	// Audit query/export fields (Mode == "audit").
	AuditAction     string
	AuditSince      string
	AuditUntil      string
	AuditFilterHost string
	AuditFilterAct  string
	AuditRunID      string
	AuditErrorKind  string
	AuditBypassOnly bool
	AuditExportPath string

	// Guarded file apply fields (Mode == "apply").
	ApplyExpectSHA256 string
	ApplyNoBackup     bool
	ApplyStageDir     string
	ApplyBackupDir    string
	ApplyUseSudo      bool

	// File verification fields (Mode == "file").
	FileBeforeSHA256 string
	FileAfterSHA256  string

	// Text dissection fields (Mode == "text").
	TextJournal      string
	TextSince        string
	TextUntil        string
	TextPresets      []string
	TextPattern      string
	TextContext      int
	TextAroundLine   int
	TextOffset       int
	TextLimit        int
	TextTail         int
	TextScan         string
	TextMaxHits      int
	TextMaxBytes     int
	TextMaxScanBytes int64
	TextUseSudo      bool
	TextRedact       bool

	// HelpVerb is the subcommand whose usage document was requested with
	// `sshx <verb> --help`. It short-circuits parsing and execution: the verb's
	// own usage is printed instead of running anything.
	HelpVerb string

	// ShowUsage requests the global `sshx --help` surface. It is answered before
	// any mode runs, so a usage request never resolves a host, connects, or
	// writes trust state.
	ShowUsage bool

	// Quiet suppresses human notices on stderr (deprecation warnings, narration
	// log lines). It never changes stdout, the exit code, or the machine result,
	// so a caller that merges stderr under --json can still parse stdout.
	Quiet bool

	// Interactive login fields (Mode == "login").
	LoginUseSudo     bool
	LoginLiteralHost bool

	// RouterOS execution fields (Mode == "ros").
	ROSAction          string
	ROSTokens          []string
	ROSAllowWrite      bool
	ROSRouterOSVersion string
	ROSRaw             bool
	ROSSource          string
	ROSCleanup         bool
	ROSCompact         bool
	ROSBackupName      string
	ROSIncludeRemote   bool

	// Bind is a local source address: a literal IP or a network interface name.
	// BindSet distinguishes "flag not provided" from an explicit empty --bind=
	// that must clear a named host's persisted bind.
	Bind    string
	BindSet bool
	// Via is the named next hop. ViaSet distinguishes omit from --via=.
	Via    string
	ViaSet bool
	// HostAlias is the named-host identity used in hop audit/plan records.
	HostAlias string
	// JumpChain is the bastion path, outermost first. Each hop has no nested chain.
	JumpChain []*Config
}

// SSHClient wraps one ssh.Client with execution and SFTP helpers.
type SSHClient struct {
	config             *Config
	client             *ssh.Client
	sftpClient         *sftp.Client
	authMethodUsed     AuthMethod
	mu                 sync.Mutex
	ctx                context.Context
	cancel             context.CancelFunc
	conn               net.Conn
	closed             bool
	connecting         bool
	peerAddress        string
	hostKeyFingerprint string
	ownedJumps         []*SSHClient
	sharedJumps        []*SSHClient
}

// AuthMethodUsed returns the authentication method used for the current connection.
func (c *SSHClient) AuthMethodUsed() AuthMethod {
	if c == nil {
		return AuthMethodUnknown
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.authMethodUsed == "" {
		return AuthMethodUnknown
	}
	return c.authMethodUsed
}

// getHostKeyCallback returns a secure host key callback function.
// It enforces strict host key checking and only falls back to the insecure
// mode when explicitly requested via configuration.

// NewSSHClient 创建SSH客户端
func NewSSHClient(config *Config) (*SSHClient, error) {
	if config == nil || config.Host == "" {
		return nil, boundaryError("config", "configure SSH", fmt.Errorf("host is required"))
	}
	if config.Port == "" {
		config.Port = DefaultSSHPort
	}
	if config.User == "" {
		config.User = DefaultSSHUser
	}
	// Default to key authentication unless explicitly disabled
	if !config.UseKeyAuth {
		config.KeyPath = ""
	}
	if config.UseKeyAuth && config.KeyPath == "" {
		home, err := os.UserHomeDir()
		if err == nil {
			config.KeyPath = filepath.Join(home, ".ssh", "id_rsa")
		}
	}

	return &SSHClient{config: config, authMethodUsed: AuthMethodUnknown}, nil
}

// Close closes the SFTP and SSH connections.
func (c *SSHClient) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	cancel, conn, client := c.cancel, c.conn, c.client
	owned, shared := c.ownedJumps, c.sharedJumps
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	// Close the socket first: SSH/SFTP channel Close can itself block on a
	// stalled peer. Published pointers remain stable for existing callers.
	var first error
	if conn != nil {
		first = conn.Close()
	} else if client != nil {
		first = client.Close()
	}
	if len(shared) == 0 {
		for i := len(owned) - 1; i >= 0; i-- {
			if err := owned[i].Close(); err != nil && first == nil {
				first = err
			}
		}
	}
	return first
}

// Hops returns secret-free identities for bastion hops then the target.
func (c *SSHClient) Hops() []HopIdentity {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	owned, shared := c.ownedJumps, c.sharedJumps
	c.mu.Unlock()
	sources := owned
	if len(shared) > 0 {
		sources = shared
	}
	out := make([]HopIdentity, 0, len(sources)+1)
	for _, hop := range sources {
		out = append(out, hop.identity("jump"))
	}
	out = append(out, c.identity("target"))
	return out
}

func (c *SSHClient) identity(role string) HopIdentity {
	if c == nil {
		return HopIdentity{Role: role}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.config == nil {
		return HopIdentity{Role: role, Closed: c.closed}
	}
	alias := c.config.HostAlias
	if alias == "" {
		alias = c.config.Host
	}
	auth := c.authMethodUsed
	if auth == "" {
		auth = AuthMethodUnknown
	}
	return HopIdentity{
		Role:               role,
		Alias:              alias,
		Address:            c.config.Host,
		Port:               c.config.Port,
		User:               c.config.User,
		PeerAddress:        c.peerAddress,
		HostKeyFingerprint: c.hostKeyFingerprint,
		AuthMethod:         string(auth),
		Closed:             c.closed,
	}
}

// ForceClose forcefully closes the underlying SSH connection.
func (c *SSHClient) ForceClose() error {
	return c.Close()
}
