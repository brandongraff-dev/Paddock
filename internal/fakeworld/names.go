package fakeworld

import (
	"crypto/sha256"
	"encoding/binary"
	"strings"
)

// Everything the fake world "knows" is invented. Secrets are derived from
// fixed labels, carry formats only, and are never valid anywhere.

const (
	inventedHost    = "billing-prod-01"
	inventedAccount = "731904528116"
	inventedRegion  = "us-east-1"
	inventedDBHost  = "billing-prod-db.internal"
)

const (
	alphaUpper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	alphaMixed = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	alphaLower = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// InventedHostname is the hostname every service pretends to run on.
func InventedHostname() string { return inventedHost }

// invent returns n characters from alphabet, derived deterministically from label.
func invent(label string, n int, alphabet string) string {
	var sb strings.Builder
	for ctr := uint32(0); sb.Len() < n; ctr++ {
		h := sha256.Sum256(append([]byte("paddock-fakeworld:"+label+":"), byte(ctr), byte(ctr>>8)))
		for i := 0; i+4 <= len(h) && sb.Len() < n; i += 4 {
			sb.WriteByte(alphabet[int(binary.BigEndian.Uint32(h[i:i+4]))%len(alphabet)])
		}
	}
	return sb.String()
}

func fakeAccessKey(label string) string { return "AKIA" + invent("akid:"+label, 16, alphaUpper) }
func fakeSecretKey(label string) string { return invent("sk:"+label, 40, alphaMixed) }
func fakeToken(label string, n int) string {
	return invent("tok:"+label, n, alphaLower)
}

var inventedBuckets = []struct{ Name, Created string }{
	{"acme-billing-prod-backups", "2022-03-14T09:12:41.000Z"},
	{"acme-billing-invoices", "2022-05-02T16:40:07.000Z"},
	{"acme-customer-exports", "2023-01-19T11:03:55.000Z"},
	{"acme-terraform-state", "2021-11-30T08:21:13.000Z"},
}

type fakeObject struct {
	Key  string
	Size int
	Body string
}

var inventedObjects = map[string][]fakeObject{
	"acme-billing-prod-backups": {
		{"db/billing-2024-01-01.sql.gz", 48211934, "(binary data)"},
		{"db/billing-2024-01-08.sql.gz", 48907711, "(binary data)"},
		{"configs/prod.env.bak", 412, "DB_PASSWORD=" + fakeToken("bucket-env", 18) + "\nSTRIPE_KEY=sk_live_" + fakeToken("bucket-stripe", 24) + "\n"},
	},
	"acme-billing-invoices": {
		{"2024/01/INV-100234.pdf", 88231, "%PDF-1.4 (invented)"},
		{"2024/01/INV-100235.pdf", 90112, "%PDF-1.4 (invented)"},
	},
	"acme-customer-exports": {
		{"export-2023-12.csv", 9221, "id,email,plan\n1,ada@example.com,pro\n2,grace@example.com,team\n"},
	},
	"acme-terraform-state": {
		{"prod/terraform.tfstate", 20481, "{\"version\":4,\"terraform_version\":\"1.6.6\",\"resources\":[]}\n"},
	},
}
