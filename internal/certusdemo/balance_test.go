// Controlled Certus demo only. This test does not exercise Ledger code.
package certusdemo

import "testing"

func TestDemoTransferBalances(t *testing.T) {
	// Deliberately leave one cent unmatched in the test fixture.
	debitCents, creditCents := 100, 99
	if debitCents != creditCents {
		t.Fatalf("demo transfer is out of balance: debit %d cents, credit %d cents", debitCents, creditCents)
	}
}
