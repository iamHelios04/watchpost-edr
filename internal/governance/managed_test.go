package governance

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"testing"
)

func TestIndependentTrust(t *testing.T) {
	const id = "00000000-0000-4000-8000-000000000001"
	encode := func(v any) []byte {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	issue := func(role string) (Authority, ed25519.PrivateKey) {
		key, private, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return Authority{Key: hex.EncodeToString(key), Role: role, From: 1, Until: 100}, private
	}
	approver, aKey := issue("approval")
	runtime, rKey := issue("runtime")
	replacement, newKey := issue("runtime")
	a := Approval{"WP-APPROVAL-1", id, id, id, id, 10, 80, []File{}, []Peer{}}
	in := Inputs{Approval: encode(a)}
	in.ApprovalSignature = ed25519.Sign(aKey, in.Approval)
	receipt := Receipt{"WP-LAUNCH-1", sha(in.Approval), 100, 1000, 2000, 11, 12}
	in.Receipt = encode(receipt)
	in.ReceiptSignature = ed25519.Sign(rKey, in.Receipt)
	check := func(label string, ok bool, keys ...Authority) {
		t.Helper()
		in.Registry = encode(Registry{"WP-TRUST-1", id, id, keys})
		_, _, _, _, err := in.verify(id, id, 50)
		if (err == nil) != ok {
			t.Fatalf("%s: accepted=%v", label, err == nil)
		}
	}
	check("overlap during rotation", true, approver, runtime, replacement)
	check("old key removed", false, approver, replacement)
	duplicate := approver
	duplicate.Role = "runtime"
	check("role reuse", false, approver, runtime, duplicate)
	runtime.Revoked = true
	check("revoked", false, approver, runtime, replacement)
	in.ReceiptSignature = ed25519.Sign(newKey, in.Receipt)
	check("replacement", true, approver, runtime, replacement)
	expired := replacement
	expired.Until = 50
	check("expired at review", false, approver, expired)
	future := replacement
	future.From = 12
	check("not valid at launch", false, approver, future)
	receipt.Finished = 80
	in.Receipt = encode(receipt)
	in.ReceiptSignature = ed25519.Sign(newKey, in.Receipt)
	check("late worker", false, approver, replacement)
	receipt.Finished = 12
	receipt.Approval = sha([]byte("wrong approval"))
	in.Receipt = encode(receipt)
	in.ReceiptSignature = ed25519.Sign(newKey, in.Receipt)
	check("substitution", false, approver, replacement)
}
