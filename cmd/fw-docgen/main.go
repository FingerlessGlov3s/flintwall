// Command fw-docgen writes the user docs' reference pages from the schema registry.
//
//	fw-docgen [-site site] [-catalogue docs/spec/settings]   write site/content/reference
//	fw-docgen -check                                         fail if the committed pages differ
//
// Run it from the top of the repo after changing the schema. The output is deterministic.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"flintwall.org/flintwall/internal/docgen"
	"flintwall.org/flintwall/internal/schema/all"
)

func main() {
	site := flag.String("site", "site", "the Hugo site's directory")
	cat := flag.String("catalogue", "docs/spec/settings", "the settings catalogue, for error and warning codes")
	check := flag.Bool("check", false, "write nothing, and exit 1 if the committed pages differ")
	flag.Parse()
	if err := run(*site, *cat, *check); err != nil {
		fmt.Fprintln(os.Stderr, "fw-docgen:", err)
		os.Exit(1)
	}
}

func run(site, cat string, check bool) error {
	reg, err := all.Registry()
	if err != nil {
		return err
	}
	codes, err := docgen.LoadCodes(cat)
	if err != nil {
		return err
	}
	files, err := docgen.Generate(reg, codes)
	if err != nil {
		return err
	}
	content := filepath.Join(site, "content")
	if check {
		diff, err := docgen.Diff(content, files)
		if err != nil {
			return err
		}
		for _, d := range diff {
			fmt.Fprintln(os.Stderr, d)
		}
		if len(diff) > 0 {
			return fmt.Errorf("%d generated pages are out of date: run fw-docgen", len(diff))
		}
		return nil
	}
	if err := docgen.Write(content, files); err != nil {
		return err
	}
	fmt.Printf("wrote %d pages under %s\n", len(files), content)
	return nil
}
