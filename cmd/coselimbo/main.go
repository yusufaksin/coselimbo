// Command coselimbo runs the CoseLimbo CBOR/COSE pathological corpus and
// grammar-guided differential fuzzer across Go and Node.js production libraries.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/yusufaksin/coselimbo/internal/cose"
	"github.com/yusufaksin/coselimbo/internal/harness"
	"github.com/yusufaksin/coselimbo/internal/mutate"
	"github.com/yusufaksin/coselimbo/internal/oracle"
	"github.com/yusufaksin/coselimbo/internal/report"
	"github.com/yusufaksin/coselimbo/internal/webauthn"
)

func main() {
	if err := runCLI(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "coselimbo: %v\n", err)
		os.Exit(1)
	}
}

func runCLI(args []string) error {
	if len(args) == 0 {
		printUsage()
		return fmt.Errorf("missing subcommand (expected 'run', 'fuzz', or 'list')")
	}

	switch args[0] {
	case "run":
		fs := flag.NewFlagSet("run", flag.ContinueOnError)
		outDir := fs.String("out", "results", "output directory for matrix.json, report.md, and scorecard.html")
		pagesPath := fs.String("pages", "docs/index.html", "GitHub Pages static HTML scorecard output path (empty to skip)")
		rootDir := fs.String("root", "", "repository root containing harnesses/node (auto-detected if empty)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		root, err := resolveRoot(*rootDir)
		if err != nil {
			return err
		}

		cases, err := loadFullCorpus()
		if err != nil {
			return fmt.Errorf("generate corpus: %w", err)
		}

		adapters, err := harness.DefaultAdapters(root)
		if err != nil {
			return fmt.Errorf("init adapters: %w", err)
		}

		rep, err := oracle.Run(context.Background(), cases, adapters)
		if err != nil {
			return fmt.Errorf("oracle run: %w", err)
		}

		matrixPath := filepath.Join(*outDir, "matrix.json")
		reportPath := filepath.Join(*outDir, "report.md")
		htmlPath := filepath.Join(*outDir, "scorecard.html")

		if err := report.WriteMatrixJSON(matrixPath, rep); err != nil {
			return fmt.Errorf("write %s: %w", matrixPath, err)
		}
		if err := report.WriteMarkdownReport(reportPath, rep); err != nil {
			return fmt.Errorf("write %s: %w", reportPath, err)
		}
		if err := report.WriteHTMLScorecard(htmlPath, rep); err != nil {
			return fmt.Errorf("write %s: %w", htmlPath, err)
		}
		if *pagesPath != "" {
			if err := report.WriteHTMLScorecard(*pagesPath, rep); err != nil {
				return fmt.Errorf("write %s: %w", *pagesPath, err)
			}
		}

		report.RenderTerminalSummary(os.Stdout, rep)
		fmt.Fprintf(os.Stdout, "\nArtifacts written:\n  - %s\n  - %s\n  - %s\n", matrixPath, reportPath, htmlPath)
		if *pagesPath != "" {
			fmt.Fprintf(os.Stdout, "  - %s\n", *pagesPath)
		}
		return nil

	case "fuzz":
		fs := flag.NewFlagSet("fuzz", flag.ContinueOnError)
		seed := fs.Int64("seed", 42, "deterministic PRNG seed for grammar-guided mutations")
		iters := fs.Int("iters", 250, "number of mutated CBOR/COSE candidates to generate")
		outDir := fs.String("out", "results", "output directory for fuzz_findings.json")
		rootDir := fs.String("root", "", "repository root containing harnesses/node (auto-detected if empty)")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}

		root, err := resolveRoot(*rootDir)
		if err != nil {
			return err
		}

		adapters, err := harness.DefaultAdapters(root)
		if err != nil {
			return fmt.Errorf("init adapters: %w", err)
		}

		fuzzRep, err := mutate.RunFuzz(context.Background(), *seed, *iters, adapters)
		if err != nil {
			return fmt.Errorf("fuzz run: %w", err)
		}

		findingsPath := filepath.Join(*outDir, "fuzz_findings.json")
		if err := mutate.WriteFuzzFindingsJSON(findingsPath, fuzzRep); err != nil {
			return fmt.Errorf("write %s: %w", findingsPath, err)
		}

		mutate.RenderFuzzSummary(os.Stdout, fuzzRep)
		fmt.Fprintf(os.Stdout, "\nArtifact written:\n  - %s\n", findingsPath)
		return nil

	case "list":
		cases, err := loadFullCorpus()
		if err != nil {
			return err
		}
		for i, tc := range cases {
			fmt.Printf("%2d. [%-20s] %-38s (%s) %s\n", i+1, tc.Kind, tc.ID, tc.RFCRef, tc.Title)
		}
		return nil

	case "-h", "--help", "help":
		printUsage()
		return nil

	default:
		printUsage()
		return fmt.Errorf("unknown subcommand %q", args[0])
	}
}

func printUsage() {
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  coselimbo run [-out results] [-pages docs/index.html] [-root .]  Run differential oracle and generate scorecard")
	fmt.Fprintln(os.Stderr, "  coselimbo fuzz [--seed 42] [--iters 250] [-out results]          Run grammar-guided fuzzer + delta-minimizer")
	fmt.Fprintln(os.Stderr, "  coselimbo list                                                   List all corpus test vectors")
}

func loadFullCorpus() ([]cose.TestCase, error) {
	coseCases, err := cose.GenerateCorpus()
	if err != nil {
		return nil, err
	}
	waCases, err := webauthn.GenerateCorpus()
	if err != nil {
		return nil, err
	}
	waAssertCases, err := webauthn.GenerateAssertionCorpus()
	if err != nil {
		return nil, err
	}
	out := append(coseCases, waCases...)
	return append(out, waAssertCases...), nil
}

func resolveRoot(explicit string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	dir := cwd
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return cwd, nil
		}
		dir = parent
	}
}
