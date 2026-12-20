//go:build windows

package winfspacl

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/winfsp/go-winfsp"
	"golang.org/x/sys/windows"
)

func TestDefaultRootSDDL(t *testing.T) {
	sd, err := sdFromSDDL(defaultRootSDDL)
	require.NoError(t, err)
	assert.Contains(t, sd.String(), "(A;OICI;FA;;;WD)", "Everyone must have full control, inherited by children")
}

func TestInvalidSDDL(t *testing.T) {
	_, err := sdFromSDDL("not sddl")
	assert.Error(t, err)
}

func TestInheritFromRoot(t *testing.T) {
	file, err := inheritedSDDL(defaultRootSDDL, false)
	require.NoError(t, err)
	assert.Contains(t, file, "(A;ID;FA;;;WD)", "file inherits Everyone full control as an inherited ACE")

	dir, err := inheritedSDDL(defaultRootSDDL, true)
	require.NoError(t, err)
	assert.Contains(t, dir, "(A;OICIID;FA;;;WD)", "folder inherits and keeps propagating")
}

func TestInheritExplicitDeny(t *testing.T) {
	const parent = "O:BAG:SYD:P(D;OICI;FW;;;BG)(A;OICI;FA;;;WD)"
	file, err := inheritedSDDL(parent, false)
	require.NoError(t, err)
	assert.Contains(t, file, "(D;ID;FW;;;BG)", "explicit deny is inherited")
	assert.Contains(t, file, "(A;ID;FA;;;WD)")
	assert.Less(t, indexOf(file, "(D;ID;"), indexOf(file, "(A;ID;"), "deny must precede allow")
}

func TestInheritFlags(t *testing.T) {
	// No inherit flags: nothing flows to children.
	file, err := inheritedSDDL("O:BAG:SYD:P(A;;FA;;;WD)", false)
	require.NoError(t, err)
	assert.NotContains(t, file, ";WD)")

	// Container only: folders get it, files do not.
	const containerOnly = "O:BAG:SYD:P(A;CI;FA;;;WD)"
	file, err = inheritedSDDL(containerOnly, false)
	require.NoError(t, err)
	assert.NotContains(t, file, ";WD)")
	dir, err := inheritedSDDL(containerOnly, true)
	require.NoError(t, err)
	assert.Contains(t, dir, ";WD)")

	// Inherit-only and no-propagate: inherited by the child, not further.
	dir, err = inheritedSDDL("O:BAG:SYD:P(A;OICINP;FR;;;BU)", true)
	require.NoError(t, err)
	assert.Contains(t, dir, "(A;ID;FR;;;BU)", "one level only: NP strips the inherit flags")
}

func TestAutoInheritMarksCopiedACEs(t *testing.T) {
	// What WinFsp hands to Create: parent's ACEs copied unmarked, plus an
	// explicit ACE of the creator.
	created, err := sdFromSDDL("O:BAG:SYD:(A;;FR;;;BU)(A;;FA;;;WD)")
	require.NoError(t, err)
	got, err := autoInheritSDDL(defaultRootSDDL, created, false)
	require.NoError(t, err)
	assert.Contains(t, got, "(A;ID;FA;;;WD)", "ACE matching the parent is marked inherited")
	assert.Contains(t, got, "(A;;FR;;;BU)", "creator's explicit ACE is kept explicit")
}

func loadWinFSP(t *testing.T) {
	t.Helper()
	if err := winfsp.LoadWinFSP(); err != nil {
		t.Skipf("WinFsp is not installed: %v", err)
	}
}

func TestMergePreservesUnmodifiedParts(t *testing.T) {
	loadWinFSP(t)
	const current = "O:BAG:SYD:P(A;OICI;FA;;;WD)"

	// Only the DACL is modified: owner and group must be preserved.
	mod, err := sdFromSDDL("D:P(A;;FR;;;BU)")
	require.NoError(t, err)
	got, err := mergeSDDL(current, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, mod)
	require.NoError(t, err)
	assert.Contains(t, got, "O:BA")
	assert.Contains(t, got, "G:SY")
	assert.Contains(t, got, "(A;;FR;;;BU)")
	assert.NotContains(t, got, ";WD)", "old ACE replaced")

	// Only the owner is modified: the DACL and group must be preserved.
	// Use the process user first.
	tok, err := windows.OpenCurrentProcessToken()
	require.NoError(t, err)
	defer func() { _ = tok.Close() }()
	user, err := tok.GetTokenUser()
	require.NoError(t, err)
	mod, err = sdFromSDDL("O:" + user.User.Sid.String())
	require.NoError(t, err)
	got, err = mergeSDDL(current, windows.OWNER_SECURITY_INFORMATION, mod)
	require.NoError(t, err)
	merged, err := sdFromSDDL(got)
	require.NoError(t, err)
	owner, _, err := merged.Owner()
	require.NoError(t, err)
	assert.True(t, owner.Equals(user.User.Sid), "owner changed to the process user")
	assert.Contains(t, got, "(A;OICI;FA;;;WD)")
	assert.Contains(t, got, "G:SY")

	// An owner that is not the process user must be accepted too: WinFsp
	// has already checked WRITE_OWNER for the client.
	mod, err = sdFromSDDL("O:BU")
	require.NoError(t, err)
	got, err = mergeSDDL(current, windows.OWNER_SECURITY_INFORMATION, mod)
	require.NoError(t, err)
	assert.Contains(t, got, "O:BU")
	assert.Contains(t, got, "(A;OICI;FA;;;WD)")
}

func TestMergeDisableInheritance(t *testing.T) {
	loadWinFSP(t)
	inherited, err := inheritedSDDL(defaultRootSDDL, true)
	require.NoError(t, err)
	assert.NotContains(t, inherited, "D:P", "child is not protected")

	// What Explorer sends for "disable inheritance, convert to explicit".
	mod, err := sdFromSDDL("D:P(A;OICI;FA;;;WD)")
	require.NoError(t, err)
	got, err := mergeSDDL(inherited, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, mod)
	require.NoError(t, err)
	assert.Contains(t, got, "D:P", "protected: stops inheriting from the parent")
	assert.Contains(t, got, "(A;OICI;FA;;;WD)")
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}
