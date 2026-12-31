package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/netsanitizer/netsanitizer/internal/securityban"
)

func main() {
	var table string
	flag.StringVar(&table, "table", securityban.DefaultTable, "nft table")
	flag.Parse()
	if len(flag.Args()) < 2 || flag.Args()[0] != "unban" {
		fmt.Fprintln(os.Stderr, "usage: netsanitizer-security [-table name] unban <ip>")
		os.Exit(2)
	}
	b := securityban.New(table)
	if err := b.Unban(flag.Args()[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println("ok")
}
