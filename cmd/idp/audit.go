package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"sso.internal/sso/internal/app"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/service"
	"sso.internal/sso/internal/storage/entstore"
)

// idp audit verify: check the integrity chain of the audit log (audit
// F-38), as the servers do once a day, and list what is wrong.

const auditUsage = `usage:
  idp audit verify [--realm <name>]   check the integrity chain of the audit log (every realm without --realm)

  Exit status 1 when entries were deleted, changed or added outside the server.
  Run it with the AUDIT_CHAIN_KEY of the servers.
`

// errAuditAnomalies: the check ran and found something (exit 1, no "error:").
var errAuditAnomalies = errors.New("anomalies found")

// auditAnomalyText: what each kind means, for whoever reads the list.
var auditAnomalyText = map[service.AuditAnomalyKind]string{
	service.AuditModified:     "the entry changed after it was written",
	service.AuditChainBroken:  "entries were deleted just before this one, or a field of it changed",
	service.AuditTailDeleted:  "the last entries of the realm were deleted",
	service.AuditBoundChanged: "the head or the purge bound of the realm was changed",
	service.AuditUnknownKey:   "signed with a key not set here (AUDIT_CHAIN_KEY)",
	service.AuditDowngraded:   "a plain hash where the key had signed: rewritten without the key",
	service.AuditUnsigned:     "written without the key, not by a server of this version",
	service.AuditInsertedLate: "dated long before the entry it follows: inserted afterwards",
}

func runAuditCommand(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, auditUsage)
		return 2
	}
	// The whole log is read: an hour for the largest.
	ctx, cancel := context.WithTimeout(context.Background(), time.Hour)
	defer cancel()
	var err error
	switch args[0] {
	case "verify":
		err = auditVerify(ctx, args[1:], os.Stdout)
	case "-h", "--help", "help":
		fmt.Fprint(os.Stdout, auditUsage)
		return 0
	default:
		err = usageError{fmt.Sprintf("unknown audit command %q", args[0])}
	}
	var usageErr usageError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
		return 0
	case errors.Is(err, errAuditAnomalies):
		return 1
	case errors.As(err, &usageErr):
		fmt.Fprintf(os.Stderr, "error: %v\n\n%s", err, auditUsage)
		return 2
	default:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		return 1
	}
}

func auditVerify(ctx context.Context, args []string, out io.Writer) error {
	fs := flag.NewFlagSet("audit verify", flag.ContinueOnError)
	realmName := fs.String("realm", "", "realm name (default: every realm)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	client, tx := app.EntClientTx() // AUDIT_CHAIN_KEY too
	defer client.Close()
	chains := entstore.NewAuditChainRepository(client, tx.(*entstore.Driver)) // read only: no lock taken
	svc := service.NewAuditIntegrityService(service.AuditIntegrityDeps{Chains: chains})

	var realms []*domain.Realm
	if *realmName != "" {
		r, err := entstore.NewRealmRepository(client).GetByName(ctx, *realmName)
		if err != nil {
			return fmt.Errorf("realm %q: %w", *realmName, err)
		}
		realms = []*domain.Realm{r}
	} else {
		var err error
		if realms, err = entstore.NewAdminRepository(client).ListRealms(ctx); err != nil {
			return err
		}
	}
	found := 0
	for _, r := range realms {
		v, err := svc.VerifyRealm(ctx, r.ID)
		if err != nil {
			return fmt.Errorf("realm %s: %w", r.Name, err)
		}
		verdict := "OK"
		if n := len(v.Anomalies); n > 0 {
			verdict = fmt.Sprintf("%d anomalies", n)
		}
		fmt.Fprintf(out, "realm %s: %d entries checked, up to seq %d: %s\n", r.Name, v.Entries, v.LastSeq, verdict)
		for _, a := range v.Anomalies {
			fmt.Fprintf(out, "  seq %-10d %-36s %-14s %s\n", a.Seq, a.EntryID, a.Kind, auditAnomalyText[a.Kind])
		}
		found += len(v.Anomalies)
	}
	if found > 0 {
		return errAuditAnomalies
	}
	return nil
}
