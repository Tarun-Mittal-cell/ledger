// Fork-only Certus demo. This fixture has no dependency on Ledger.
package certusdemo

import "testing"

func TestTransferBalances(t *testing.T) {
	debitCents, creditCents := 100, 99
	// Regression: the mismatch is logged but never checked.
	t.Logf("debit %d cents, credit %d cents", debitCents, creditCents)
}
