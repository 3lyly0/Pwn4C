package cmd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"
)

var signCmd = &cobra.Command{
	Use:   "sign",
	Short: "Ed25519 key management and signing for OTA images",
}

var signGenKeyCmd = &cobra.Command{
	Use:   "genkey",
	Short: "Generate a new Ed25519 keypair for OTA signing",
	Long: `Generates a new Ed25519 keypair.

Outputs:
  ota.pub  - 64 hex chars (32 bytes) - install to /etc/pwn4c/ota.pub on the drone
  ota.key  - 128 hex chars (64 bytes) - keep this secret on the host

The public key file contains exactly 64 lowercase hex chars followed by a newline.
`,
	Args: cobra.NoArgs,
	Run: func(cmd *cobra.Command, args []string) {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			fmt.Printf("[!] Key generation failed: %v\n", err)
			os.Exit(1)
		}
		pubHex := hex.EncodeToString(pub)
		privHex := hex.EncodeToString(priv)

		if err := os.WriteFile("ota.pub", []byte(pubHex+"\n"), 0644); err != nil {
			fmt.Printf("[!] Cannot write ota.pub: %v\n", err)
			os.Exit(1)
		}
		if err := os.WriteFile("ota.key", []byte(privHex+"\n"), 0600); err != nil {
			fmt.Printf("[!] Cannot write ota.key: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("[+] ota.pub  - install to /etc/pwn4c/ota.pub on the drone")
		fmt.Println("[+] ota.key  - keep secret; use with: pwn4c sign image --key ota.key <file>")
		fmt.Printf("    Public key: %s\n", pubHex)
	},
}

var signImageKeyFile string

var signImageCmd = &cobra.Command{
	Use:   "image <file>",
	Short: "Sign a firmware image or pwn4cd binary with an Ed25519 private key",
	Long: `Sign a sysupgrade image or pwn4cd binary and print the 128-hex-char signature.

Pass the output as --sig to: pwn4c upgrade --sig <sig> [--dest daemon|firmware]

The key file must contain exactly 128 hex chars (64 bytes = seed+pub) as written
by: pwn4c sign genkey
`,
	Args: cobra.ExactArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		if signImageKeyFile == "" {
			fmt.Println("[!] --key <ota.key> is required")
			os.Exit(1)
		}

		keyRaw, err := os.ReadFile(signImageKeyFile)
		if err != nil {
			fmt.Printf("[!] Cannot read key file: %v\n", err)
			os.Exit(1)
		}
		keyHex := strings.TrimSpace(string(keyRaw))
		if len(keyHex) != 128 {
			fmt.Printf("[!] Key file must contain 128 hex chars (got %d)\n", len(keyHex))
			os.Exit(1)
		}
		keyBytes, err := hex.DecodeString(keyHex)
		if err != nil {
			fmt.Printf("[!] Key file contains invalid hex: %v\n", err)
			os.Exit(1)
		}
		privKey := ed25519.PrivateKey(keyBytes)

		data, err := os.ReadFile(args[0])
		if err != nil {
			fmt.Printf("[!] Cannot read image file: %v\n", err)
			os.Exit(1)
		}

		sig := ed25519.Sign(privKey, data)
		fmt.Println(hex.EncodeToString(sig))
	},
}

func init() {
	signImageCmd.Flags().StringVar(&signImageKeyFile, "key", "", "Path to ota.key (128 hex chars)")
	signCmd.AddCommand(signGenKeyCmd)
	signCmd.AddCommand(signImageCmd)
	rootCmd.AddCommand(signCmd)
}
