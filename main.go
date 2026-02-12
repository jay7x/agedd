package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"github.com/spf13/cobra"
)

type LogFormat int8

const (
	httpTimeout           = 60 * time.Second
	httpReadHeaderTimeout = 5 * time.Second

	LogFormatJSON LogFormat = iota
	LogFormatText
)

var (
	identities    []age.Identity
	identityMutex sync.RWMutex // Mutex to protect identities when reloading

	identityPath   string
	socketPath     string
	logLevel       string
	maxRequestSize int64

	version = "unknown"
	commit  = "unknown"

	logger *slog.Logger
)

// Root command for the application
var rootCmd = &cobra.Command{
	Use:   "agedd",
	Short: "AGE decryption daemon",
}

// Command to show version
var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Print the version number",
	Run: func(cmd *cobra.Command, args []string) {
		fmt.Printf("agedd %s (%s)\n", version, commit)
	},
}

// Command to start the server
var serveCmd = &cobra.Command{
	Use:   "serve",
	Short: "Start the AGE decryption daemon",
	Run: func(cmd *cobra.Command, args []string) {
		// We want JSON logger here
		logger = makeLogger(LogFormatJSON)

		// Validate paths
		if err := validatePaths(); err != nil {
			log.Fatalf("Invalid paths: %v", err)
		}

		// Load initial identity
		var err error
		identities, err = loadIdentities(identityPath, logger)
		if err != nil {
			log.Fatalf("Failed to load identity: %v", err)
		}

		// Remove any old socket file if it exists
		if err := os.RemoveAll(socketPath); err != nil {
			log.Fatalf("Failed to remove old socket: %v", err)
		}

		syscall.Umask(0o177) // results in socket mode 0600
		listener, err := net.Listen("unix", socketPath)
		if err != nil {
			log.Fatalf("Failed to listen on socket: %v", err)
		}
		defer listener.Close()

		server := &http.Server{
			Handler: connectionIDMiddleware(http.TimeoutHandler(
				http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					// Log incoming requests
					logRequest(r)

					switch r.URL.Path {
					case "/decrypt":
						decryptHandler(w, r)
					case "/reload-identity":
						reloadIdentityHandler(w, r)
					case "/health":
						w.WriteHeader(http.StatusOK)
						w.Write([]byte("OK"))
					default:
						http.NotFound(w, r)
					}
				}),
				httpTimeout, "request timeout",
			)),
			ReadHeaderTimeout: httpReadHeaderTimeout,
			ErrorLog:          log.Default(),
		}

		// Create a context for graceful shutdown
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		// Start the server in a goroutine
		go func() {
			logger.Info(fmt.Sprintf("Server is listening on unix://%s", socketPath))
			if err := server.Serve(listener); err != nil && !errors.Is(err, http.ErrServerClosed) {
				log.Fatalf("HTTP server error: %v", err)
			}
		}()

		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)

		// Wait for shutdown signal
		s := <-sig
		logger.Info(fmt.Sprintf("Received signal %v, shutting down...\n", s))

		// Handle graceful shutdown with context timeout
		shutdownCtx, shutdownCancel := context.WithTimeout(ctx, 5*time.Second)
		defer shutdownCancel()

		if err := server.Shutdown(shutdownCtx); err != nil {
			log.Fatalf("Error shutting down server: %v", err)
		}

		logger.Info("Server shutdown complete")
	},
}

// Command to reload the identity (client mode)
var reloadCmd = &cobra.Command{
	Use:   "reload",
	Short: "Reload the identity of a running AGE decryption daemon",
	Run: func(cmd *cobra.Command, args []string) {
		// Use stderr for logs in CLI mode
		logger = makeLogger(LogFormatText)

		if socketPath == "" {
			log.Fatal("socket path is required")
		}

		// Send the HTTP request to reload the identity
		err := reloadIdentityClient(socketPath)
		if err != nil {
			log.Fatalf("Failed to reload identity: %v", err)
		}

		logger.Info("Identity reloaded successfully")
	},
}

// Command to decrypt data by communicating with a running daemon (client mode)
var decryptCmd = &cobra.Command{
	Use:   "decrypt [INPUT_FILE] [OUTPUT_FILE]",
	Short: "Decrypt AGE-encrypted data using the running daemon",
	Long: `Decrypt AGE-encrypted data by communicating with a running agedd daemon.
Reads from INPUT_FILE or stdin if INPUT_FILE is "-" or omitted.
Writes to OUTPUT_FILE if provided, otherwise outputs to stdout.`,
	Args: cobra.RangeArgs(0, 2), // Accept 0 to 2 arguments
	Run: func(cmd *cobra.Command, args []string) {
		// Use stderr for logs in CLI mode
		logger = makeLogger(LogFormatText)

		if socketPath == "" {
			log.Fatal("socket path is required")
		}

		// Determine input source
		var input io.Reader = os.Stdin
		var inputName string = "stdin"

		if len(args) > 0 && args[0] != "-" {
			f, err := os.Open(args[0])
			if err != nil {
				log.Fatalf("Failed to open input file %s: %v", args[0], err)
			}
			defer f.Close()
			input = f
			inputName = args[0]
		}

		// Determine output destination
		var output io.Writer = os.Stdout
		var outputName string = "stdout"

		if len(args) >= 2 && args[1] != "-" {
			// Second argument is the output file
			f, err := os.Create(args[1])
			if err != nil {
				log.Fatalf("Failed to create output file %s: %v", args[1], err)
			}
			defer f.Close()
			output = f
			outputName = args[1]
		}

		logger.Debug(fmt.Sprintf("Posting data from %s to daemon via %s, writing to %s...", inputName, socketPath, outputName))

		// Decrypt and stream to output
		if err := decryptClient(socketPath, input, output); err != nil {
			// Handle broken pipe gracefully (e.g., `agedd decrypt file | head`)
			if errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrClosedPipe) {
				os.Exit(0)
			}
			log.Fatalf("Decryption failed for %s: %v", inputName, err)
		}
	},
}

func getEnvWithDefault(name string, defaultValue string) string {
	ev, found := os.LookupEnv(name)
	if !found {
		return defaultValue
	}
	return ev
}

func main() {
	// Add flags to the root command
	rootCmd.PersistentFlags().StringVar(&identityPath, "identity", getEnvWithDefault("AGEDD_IDENTITY_FILE", ""), "Path to the age or SSH private key")
	rootCmd.PersistentFlags().StringVar(&socketPath, "socket", getEnvWithDefault("AGEDD_SOCKET", ""), "Unix socket path to create")
	rootCmd.PersistentFlags().StringVar(&logLevel, "log-level", getEnvWithDefault("AGEDD_LOG_LEVEL", "info"), "Set the log level (options: debug, info, warn, error)")
	rootCmd.PersistentFlags().Int64Var(&maxRequestSize, "max-request-size", 16<<20, "Set the maximum request size in bytes")

	// Add commands to the root command
	rootCmd.AddCommand(
		serveCmd,
		reloadCmd,
		decryptCmd,
		versionCmd,
	)

	rootCmd.Execute()
}

func decryptHandler(w http.ResponseWriter, r *http.Request) {
	logWithCID := getLogger(r)

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)
	defer r.Body.Close()

	logWithCID.Debug("Decrypting stream")
	err := decryptStream(w, r.Body)
	if err != nil {
		logWithCID.Error(fmt.Sprintf("%v", err))
		// Return a generic error message to hide possible sensitive details
		http.Error(w, "Decryption failed! See server logs for details.", http.StatusBadRequest)
		return
	}
}

// Decrypt data in a stream-based way
func decryptStream(w io.Writer, r io.Reader) error {
	identityMutex.RLock()
	ageReader, err := age.Decrypt(r, identities...)
	identityMutex.RUnlock()
	if err != nil {
		return fmt.Errorf("decrypt error: %w", err)
	}

	// Directly stream the decrypted data to the client (no buffering)
	_, err = io.Copy(w, ageReader)
	return err
}

// Load AGE identities from path. Use specified logger to log.
// `logger` is used to log connection_id when called from reloadIdentityHandler.
func loadIdentities(path string, myLogger *slog.Logger) ([]age.Identity, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	// First try to parse as standard AGE identity
	identities, err := age.ParseIdentities(strings.NewReader(string(content)))
	if err == nil && len(identities) > 0 {
		return identities, nil
	}

	myLogger.Debug("Failed to parse identities as AGE-native, trying as SSH")

	// If that fails, try to parse as SSH private key
	sshIdentity, err := agessh.ParseIdentity(content)
	if err != nil {
		return nil, fmt.Errorf("failed to load identity: %w", err)
	}

	myLogger.Debug("Identities loaded")
	return []age.Identity{sshIdentity}, nil
}

func validatePaths() error {
	if _, err := os.Stat(identityPath); os.IsNotExist(err) {
		return fmt.Errorf("identity file does not exist: %s", identityPath)
	}
	if _, err := os.Stat(filepath.Dir(socketPath)); os.IsNotExist(err) {
		return fmt.Errorf("socket directory does not exist: %s", filepath.Dir(socketPath))
	}
	return nil
}

func reloadIdentityHandler(w http.ResponseWriter, r *http.Request) {
	logWithCID := getLogger(r)

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Reload identity from file
	logWithCID.Info(fmt.Sprintf("Reloading identity from file %s", identityPath))

	var err error
	identityMutex.Lock() // Lock for write access while updating the identities
	identities, err = loadIdentities(identityPath, logWithCID)
	identityMutex.Unlock()
	if err != nil {
		http.Error(w, "Identity reload failed! See server logs for details", http.StatusInternalServerError)
		return
	}

	logWithCID.Info("Identity reloaded successfully")
	w.WriteHeader(http.StatusOK)
	w.Write([]byte("Identity reloaded successfully"))
}

// Reload identities by communicating to daemon
func reloadIdentityClient(socketPath string) error {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketPath)
		},
		// Disable connection reuse (we only make one request)
		DisableKeepAlives: true,
	}
	client := &http.Client{Transport: transport}

	req, err := http.NewRequest("POST", "http://unix/reload-identity", nil)
	if err != nil {
		return err
	}

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to send reload request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("reload failed: status=%d body=%s", resp.StatusCode, string(body))
	}
	return nil
}

// decryptClient streams encrypted data to daemon and writes decrypted output
func decryptClient(socketPath string, input io.Reader, output io.Writer) error {
	// Custom transport for Unix sockets
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return net.Dial("unix", socketPath)
		},
		// Disable connection reuse (we only make one request)
		DisableKeepAlives: true,
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   httpTimeout,
	}

	// ✅ Directly pass input reader to HTTP request
	req, err := http.NewRequest("POST", "http://unix/decrypt", input)
	if err != nil {
		return fmt.Errorf("request creation failed: %w", err)
	}

	resp, err := client.Do(req)
	if err != nil {
		// Special case: broken pipe when output is piped (e.g., `| head`)
		if errors.Is(err, syscall.EPIPE) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil // Graceful exit
		}
		return fmt.Errorf("daemon communication failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("decryption failed: %s", strings.TrimSpace(string(body)))
	}

	// Stream decrypted output directly to stdout
	if _, err := io.Copy(output, resp.Body); err != nil {
		if errors.Is(err, syscall.EPIPE) {
			return nil // Broken pipe (e.g., `| head`) – not an error
		}
		return fmt.Errorf("output write failed: %w", err)
	}

	return nil
}

func logRequest(r *http.Request) {
	logWithCID := getLogger(r)
	// Log incoming HTTP request details (access logging)
	logWithCID.Info("Received %s request for %s", r.Method, r.URL.Path)

	// If in debug mode, log full request details (headers and body size)
	if logWithCID.Enabled(context.Background(), slog.LevelDebug) {
		kv := make([]any, 0, len(r.Header))
		for k, v := range r.Header {
			kv = append(kv, strings.ToLower(k), v)
		}
		logWithCID.Debug("Request Headers", kv...)
	}
}

// Map for log level lookup
var logLevelMap = map[string]slog.Level{
	"debug": slog.LevelDebug,
	"info":  slog.LevelInfo,
	"warn":  slog.LevelWarn,
	"error": slog.LevelError,
}

func makeLogger(format LogFormat) *slog.Logger {
	dest := os.Stderr

	ll := strings.ToLower(logLevel)
	level, ok := logLevelMap[strings.ToLower(ll)]
	if !ok {
		log.Fatalf("Invalid log level: %s", ll)
	}

	var lg *slog.Logger

	switch format {
	case LogFormatText:
		handler := slog.NewTextHandler(dest, &slog.HandlerOptions{
			Level: level,
			ReplaceAttr: func(groups []string, a slog.Attr) slog.Attr {
				if a.Key == slog.TimeKey && len(groups) == 0 {
					return slog.Attr{}
				}
				return a
			},
		})
		lg = slog.New(handler)
	case LogFormatJSON:
		handler := slog.NewJSONHandler(dest, &slog.HandlerOptions{
			Level: level,
		})
		lg = slog.New(handler)
	default:
		log.Fatal("format should be either 'text' or 'json'")
	}
	slog.SetDefault(lg) // Set default logger also
	return lg
}
