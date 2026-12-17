package config

import (
	"errors"
	"fmt"
	"strings"

	"github.com/sanekmihailow/proberotator/pkg/integration"
)

// keystoreUser is one certificate writing a keystore file on a host.
type keystoreUser struct {
	cert string
	use  integration.KeystoreUse
}

// checkKeystores fails when certificates would overwrite each other in one keystore file:
// a shared file needs merge mode on every certificate, and each one needs its own alias.
func checkKeystores(byFile map[string][]keystoreUser) error {
	var errs []error
	for where, users := range byFile {
		if len(users) < 2 {
			continue
		}
		aliases := map[string]string{}
		for _, u := range users {
			if !u.use.Merge {
				errs = append(errs, fmt.Errorf("keystore %s is shared by %s: %s needs keystore_type jks with keystore_mode merge",
					where, strings.Join(certNames(users), ", "), u.cert))
			}
			if other, ok := aliases[u.use.Alias]; ok {
				errs = append(errs, fmt.Errorf("keystore %s: %s and %s use the same alias %q", where, other, u.cert, u.use.Alias))
			}
			aliases[u.use.Alias] = u.cert
		}
	}
	return errors.Join(errs...)
}

func certNames(users []keystoreUser) []string {
	names := make([]string, 0, len(users))
	for _, u := range users {
		names = append(names, u.cert)
	}
	return names
}
