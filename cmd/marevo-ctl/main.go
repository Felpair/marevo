// marevo-ctl is the administration tool: key generation for now; user
// management and config signing come later.
package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/Felpair/marevo/internal/keys"
)

const usage = `usage:
  marevo-ctl genkey -out FILE    create a private key (mode 0600), print the public key
  marevo-ctl pubkey -key FILE    print the public key of an existing private key
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "genkey":
		err = genkey(os.Args[2:])
	case "pubkey":
		err = pubkey(os.Args[2:])
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n%s", os.Args[1], usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func genkey(args []string) error {
	fs := flag.NewFlagSet("genkey", flag.ExitOnError)
	out := fs.String("out", "", "private key file to create")
	fs.Parse(args)
	if *out == "" {
		return fmt.Errorf("-out is required")
	}
	kp, err := keys.Generate()
	if err != nil {
		return err
	}
	if err := keys.SavePrivate(*out, kp); err != nil {
		return err
	}
	fmt.Println(keys.Encode(kp.Public))
	return nil
}

func pubkey(args []string) error {
	fs := flag.NewFlagSet("pubkey", flag.ExitOnError)
	path := fs.String("key", "", "private key file")
	fs.Parse(args)
	if *path == "" {
		return fmt.Errorf("-key is required")
	}
	kp, err := keys.LoadPrivate(*path)
	if err != nil {
		return err
	}
	fmt.Println(keys.Encode(kp.Public))
	return nil
}
