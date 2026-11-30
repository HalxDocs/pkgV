package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/HalxDocs/pkgV/internal/quarantine"
	"github.com/spf13/cobra"
)

var protectedPrefixes = []string{"/usr/", "/bin/", "/sbin/", "/etc/", "/boot/", "/sys/", "/proc/", "/dev/"}

func isProtectedPath(p string) bool {
	for _, pre := range protectedPrefixes {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

func newQuarantineCommand(a *app) *cobra.Command {
	var vault, reason, restoreID string
	var list, force, forceSystem bool
	cmd := &cobra.Command{
		Use:   "quarantine [files...]",
		Short: "Move suspect files into a hash-verified vault (and restore them)",
		Long:  "Quarantine moves files into a vault with a manifest (SHA-256, mode, reason) and verifies integrity on restore. Nothing is deleted: restore puts the exact bytes back. System directories (/usr, /etc, …) are refused unless --force-system.",
		Args:  cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			out := cmd.OutOrStdout()
			if list {
				entries, err := quarantine.List(vault)
				if err != nil {
					return err
				}
				if len(entries) == 0 {
					fmt.Fprintln(out, "quarantine vault is empty")
					return nil
				}
				for _, e := range entries {
					fmt.Fprintf(out, "%s  %s  (%s, %s)\n", e.ID, e.OriginalPath, e.Mode, e.Reason)
				}
				return nil
			}
			if restoreID != "" {
				entry, err := quarantine.Restore(vault, restoreID, force)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "restored %s -> %s\n", entry.ID, entry.OriginalPath)
				return nil
			}
			if len(args) == 0 {
				return fmt.Errorf("provide at least one file to quarantine (or use --list / --restore <id>)")
			}
			for _, path := range args {
				abs, err := filepath.Abs(path)
				if err != nil {
					return err
				}
				if isProtectedPath(abs) && !forceSystem {
					return fmt.Errorf("refusing to quarantine protected system path %s (use --force-system if you really mean it)", path)
				}
				entry, err := quarantine.Quarantine(vault, path, reason)
				if err != nil {
					return err
				}
				fmt.Fprintf(out, "quarantined %s (id=%s sha256=%.12s…)\n", entry.OriginalPath, entry.ID, entry.SHA256)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&vault, "vault", ".pkgv-quarantine", "quarantine vault directory")
	cmd.Flags().StringVar(&reason, "reason", "", "reason recorded in the manifest")
	cmd.Flags().BoolVar(&list, "list", false, "list quarantined files")
	cmd.Flags().StringVar(&restoreID, "restore", "", "restore entry by ID")
	cmd.Flags().BoolVar(&force, "force", false, "overwrite existing destination on restore")
	cmd.Flags().BoolVar(&forceSystem, "force-system", false, "allow quarantining system paths")
	return cmd
}
