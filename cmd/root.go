package cmd

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/fatih/color"
	"github.com/spf13/cobra"

	"github.com/darkcipher/silhouette/pkg/bypass"
	"github.com/darkcipher/silhouette/pkg/cdn"
	"github.com/darkcipher/silhouette/pkg/cloud"
	"github.com/darkcipher/silhouette/pkg/cors"
	"github.com/darkcipher/silhouette/pkg/dnsintel"
	"github.com/darkcipher/silhouette/pkg/firewall"
	"github.com/darkcipher/silhouette/pkg/httpclient"
	"github.com/darkcipher/silhouette/pkg/jsintel"
	"github.com/darkcipher/silhouette/pkg/origin"
	"github.com/darkcipher/silhouette/pkg/portscan"
	"github.com/darkcipher/silhouette/pkg/report"
	"github.com/darkcipher/silhouette/pkg/scanner"
	"github.com/darkcipher/silhouette/pkg/stack"
	"github.com/darkcipher/silhouette/pkg/subdomain"
	"github.com/darkcipher/silhouette/pkg/tlsintel"
	"github.com/darkcipher/silhouette/pkg/waf"
)

const version = "3.1.0"

var banner = `
   _____ _ _ _                      _   _
  / ____(_) | |                    | | | |
 | (___  _| | |__   ___  _   _  ___| |_| |_ ___
  \___ \| | | '_ \ / _ \| | | |/ _ \ __| __/ _ \
  ____) | | | | | | (_) | |_| |  __/ |_| ||  __/
 |_____/|_|_|_| |_|\___/ \__,_|\___|\__|\__\___|
`

var (
	target    string
	timeout   int
	threads   int
	userAgent string
	proxy       string
	insecure    bool
	modules     string
	verbose     bool
	quiet       bool
	outputFmt   string
	outFile     string
	rateLimit   int
	shodanKey   string
	censysID    string
	censysSecret string
)

var rootCmd = &cobra.Command{
	Use:     "silhouette",
	Short:   "Advanced infrastructure fingerprinting and security profiling tool",
	Version: version,
	Long: `Silhouette — Infrastructure Fingerprinting Tool v` + version + `

An advanced reconnaissance tool that builds a complete security profile
of a target's infrastructure from a single URL.

MODULES:
  waf       WAF detection, fingerprinting & coverage analysis
  cdn       CDN and reverse proxy identification
  tls       Certificate & TLS configuration intelligence
  stack     Technology stack & security header profiling
  firewall  Firewall rule inference & gap analysis
  bypass    WAF bypass engine (135+ encoded variants, 12 attack categories)
  jsintel   JavaScript source intelligence extraction
  dns       DNS record analysis & email security audit
  cloud     Cloud provider & region detection
  cors      CORS misconfiguration testing
  portscan  TCP port scanning (60 common + extended ports)
  subdomain Subdomain enumeration (CT logs + brute force)
  origin    Real origin IP discovery behind CDN/WAF

EXAMPLES:
  silhouette -t https://example.com                      Full scan
  silhouette -t https://example.com -m waf,bypass        Specific modules
  silhouette -t https://example.com -o json -f out.json  JSON output
  silhouette -t https://example.com --shodan-key KEY     With Shodan API

Designed for penetration testers, red teamers, and security auditors.
https://github.com/sahachamod/Silhouette`,
	RunE: runScan,
}

func init() {
	rootCmd.Flags().StringVarP(&target, "target", "t", "", "Target URL (required)")
	rootCmd.Flags().IntVar(&timeout, "timeout", 15, "Request timeout in seconds")
	rootCmd.Flags().IntVar(&threads, "threads", 5, "Maximum concurrent module threads")
	rootCmd.Flags().StringVarP(&userAgent, "user-agent", "A", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "User-Agent string")
	rootCmd.Flags().StringVar(&proxy, "proxy", "", "HTTP/SOCKS proxy (e.g., http://127.0.0.1:8080)")
	rootCmd.Flags().BoolVarP(&insecure, "insecure", "k", false, "Skip TLS certificate verification")
	rootCmd.Flags().StringVarP(&modules, "modules", "m", "all", "Modules: all,waf,cdn,tls,stack,firewall,bypass,jsintel,dns,cloud,cors,portscan,subdomain,origin")
	rootCmd.Flags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")
	rootCmd.Flags().BoolVarP(&quiet, "quiet", "q", false, "Quiet mode (minimal output)")
	rootCmd.Flags().StringVarP(&outputFmt, "output", "o", "text", "Output format: text, json, html")
	rootCmd.Flags().StringVarP(&outFile, "file", "f", "", "Write output to file")
	rootCmd.Flags().IntVar(&rateLimit, "rate-limit", 100, "Minimum milliseconds between requests")
	rootCmd.Flags().StringVar(&shodanKey, "shodan-key", "", "Shodan API key for SSL cert search (origin module)")
	rootCmd.Flags().StringVar(&censysID, "censys-id", "", "Censys API ID for cert search (origin module)")
	rootCmd.Flags().StringVar(&censysSecret, "censys-secret", "", "Censys API secret for cert search (origin module)")

	rootCmd.MarkFlagRequired("target")
}

func Execute() {
	if err := rootCmd.Execute(); err != nil {
		os.Exit(1)
	}
}

func runScan(cmd *cobra.Command, args []string) error {
	if !quiet {
		titleColor := color.New(color.FgHiCyan, color.Bold)
		titleColor.Println(banner)
		fmt.Printf("  Version : %s\n", version)
		fmt.Printf("  Target  : %s\n", target)
		fmt.Println()
	}

	parsed, err := url.Parse(target)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		return fmt.Errorf("invalid target URL: must start with http:// or https://")
	}

	if parsed.Host == "" {
		return fmt.Errorf("invalid target URL: no host specified")
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigChan
		if !quiet {
			fmt.Println("\n  [!] Scan interrupted, cleaning up...")
		}
		cancel()
	}()

	httpCfg := httpclient.Config{
		Timeout:   time.Duration(timeout) * time.Second,
		UserAgent: userAgent,
		Proxy:     proxy,
		Insecure:  insecure,
		RateLimit: time.Duration(rateLimit) * time.Millisecond,
	}
	client := httpclient.New(httpCfg)

	scanCfg := scanner.Config{
		TargetURL: target,
		Timeout:   time.Duration(timeout) * time.Second,
		Threads:   threads,
		UserAgent: userAgent,
		Proxy:     proxy,
		Insecure:  insecure,
		Verbose:   verbose,
		Quiet:     quiet,
		OutputFmt: outputFmt,
		OutputFile: outFile,
		RateLimit: time.Duration(rateLimit) * time.Millisecond,
	}

	s := scanner.New(scanCfg)
	enabledModules := parseModules(modules)

	type modEntry struct {
		key  string
		name string
		init func()
	}

	allMods := []modEntry{
		{"waf", "WAF Detection", func() {
			s.AddModule(scanner.WrapModule("waf", waf.New(client, target, verbose).Detect))
		}},
		{"cdn", "CDN / Proxy Detection", func() {
			s.AddModule(scanner.WrapModule("cdn", cdn.New(client, target, verbose).Detect))
		}},
		{"tls", "TLS Intelligence", func() {
			s.AddModule(scanner.WrapModule("tls", tlsintel.New(target, time.Duration(timeout)*time.Second, verbose).Analyze))
		}},
		{"stack", "Stack Profiling", func() {
			s.AddModule(scanner.WrapModule("stack", stack.New(client, target, verbose).Profile))
		}},
		{"firewall", "Firewall Rule Inference", func() {
			s.AddModule(scanner.WrapModule("firewall", firewall.New(client, target, verbose).Infer))
		}},
		{"bypass", "WAF Bypass Engine", func() {
			s.AddModule(scanner.WrapModule("bypass", bypass.New(client, target, verbose).Analyze))
		}},
		{"jsintel", "JavaScript Intelligence", func() {
			s.AddModule(scanner.WrapModule("jsintel", jsintel.New(client, target, verbose).Analyze))
		}},
		{"dns", "DNS Intelligence", func() {
			s.AddModule(scanner.WrapModule("dns", dnsintel.New(target, verbose).Analyze))
		}},
		{"cloud", "Cloud Provider Detection", func() {
			s.AddModule(scanner.WrapModule("cloud", cloud.New(client, target, verbose).Detect))
		}},
		{"cors", "CORS Misconfiguration Testing", func() {
			s.AddModule(scanner.WrapModule("cors", cors.New(client, target, verbose).Test))
		}},
		{"portscan", "TCP Port Scanner", func() {
			s.AddModule(scanner.WrapModule("portscan", portscan.New(target, time.Duration(timeout)*time.Second, verbose).Scan))
		}},
		{"subdomain", "Subdomain Enumeration", func() {
			s.AddModule(scanner.WrapModule("subdomain", subdomain.New(target, time.Duration(timeout)*time.Second, verbose).Enumerate))
		}},
		{"origin", "Origin IP Discovery", func() {
			finder := origin.New(client, target, time.Duration(timeout)*time.Second, verbose)
			if shodanKey != "" {
				finder.ShodanKey = shodanKey
			} else if key := os.Getenv("SHODAN_API_KEY"); key != "" {
				finder.ShodanKey = key
			}
			if censysID != "" {
				finder.CensysID = censysID
			} else if id := os.Getenv("CENSYS_API_ID"); id != "" {
				finder.CensysID = id
			}
			if censysSecret != "" {
				finder.CensysKey = censysSecret
			} else if secret := os.Getenv("CENSYS_API_SECRET"); secret != "" {
				finder.CensysKey = secret
			}
			s.AddModule(scanner.WrapModule("origin", finder.Discover))
		}},
	}

	loaded := 0
	for _, mod := range allMods {
		if enabledModules[mod.key] {
			mod.init()
			loaded++
			if !quiet {
				fmt.Printf("  [+] Module loaded: %s\n", mod.name)
			}
		}
	}

	if !quiet {
		fmt.Printf("\n  [*] Running %d modules against target...\n\n", loaded)
	}

	result, err := s.Run(ctx)
	if err != nil {
		return fmt.Errorf("scan failed: %w", err)
	}

	result.RequestCount = int(client.RequestCount())

	var output *os.File
	if outFile != "" {
		output, err = os.Create(outFile)
		if err != nil {
			return fmt.Errorf("cannot create output file: %w", err)
		}
		defer output.Close()
	} else {
		output = os.Stdout
	}

	switch outputFmt {
	case "json":
		if err := report.WriteJSON(output, result); err != nil {
			return fmt.Errorf("writing JSON output: %w", err)
		}
	case "html":
		report.WriteHTML(output, result)
		if outFile == "" && !quiet {
			fmt.Println("  [!] HTML output is best saved to a file: -o html -f report.html")
		}
	default:
		report.WriteText(output, result)
	}

	if outFile != "" && !quiet {
		fmt.Printf("\n  [+] Results saved to: %s\n", outFile)
	}

	return nil
}

func parseModules(input string) map[string]bool {
	all := map[string]bool{
		"waf":       true,
		"cdn":       true,
		"tls":       true,
		"stack":     true,
		"firewall":  true,
		"bypass":    true,
		"jsintel":   true,
		"dns":       true,
		"cloud":     true,
		"cors":      true,
		"portscan":  true,
		"subdomain": true,
		"origin":    true,
	}

	if input == "all" || input == "" {
		return all
	}

	result := make(map[string]bool)
	for _, m := range strings.Split(input, ",") {
		m = strings.TrimSpace(strings.ToLower(m))
		if _, ok := all[m]; ok {
			result[m] = true
		}
	}

	return result
}
