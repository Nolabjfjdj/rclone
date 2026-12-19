//go:build windows

package winfspacl

import (
	"fmt"
	"sync"
	"unsafe"

	"github.com/winfsp/go-winfsp"
	"golang.org/x/sys/windows"
)

// defaultRootSDDL is the descriptor of the root of the drive: Everyone has
// full control, and the permission is inherited by files and folders.
const defaultRootSDDL = "O:BAG:SYD:P(A;OICI;FA;;;WD)"

// genericMapping is the Windows GENERIC_MAPPING structure.
type genericMapping struct {
	GenericRead, GenericWrite, GenericExecute, GenericAll uint32
}

// fileAllAccess is FILE_ALL_ACCESS (STANDARD_RIGHTS_REQUIRED | SYNCHRONIZE |
// 0x1FF), which golang.org/x/sys/windows does not define.
const fileAllAccess = 0x001F01FF

// fileGenericMapping is the generic mapping WinFsp uses for files.
var fileGenericMapping = genericMapping{
	GenericRead:    windows.FILE_GENERIC_READ,
	GenericWrite:   windows.FILE_GENERIC_WRITE,
	GenericExecute: windows.FILE_GENERIC_EXECUTE,
	GenericAll:     fileAllAccess,
}

var (
	advapi32                          = windows.NewLazySystemDLL("advapi32.dll")
	procCreatePrivateObjectSecurityEx = advapi32.NewProc("CreatePrivateObjectSecurityEx")
	procDestroyPrivateObjectSecurity  = advapi32.NewProc("DestroyPrivateObjectSecurity")

	procConvertToAutoInheritPrivateObjectSecurity = advapi32.NewProc("ConvertToAutoInheritPrivateObjectSecurity")

	tokenOnce sync.Once
	token     windows.Token
	tokenErr  error
)

// impersonationToken returns an impersonation token of this process.
// CreatePrivateObjectSecurity needs one to pick the owner and group of
// descriptors it derives when no client token is available.
func impersonationToken() (windows.Token, error) {
	tokenOnce.Do(func() {
		// DuplicateTokenEx needs TOKEN_DUPLICATE on the source token,
		// which windows.OpenCurrentProcessToken does not request.
		var primary windows.Token
		tokenErr = windows.OpenProcessToken(windows.CurrentProcess(),
			windows.TOKEN_DUPLICATE|windows.TOKEN_QUERY, &primary)
		if tokenErr != nil {
			return
		}
		defer func() { _ = primary.Close() }()
		tokenErr = windows.DuplicateTokenEx(primary, windows.TOKEN_QUERY, nil,
			windows.SecurityImpersonation, windows.TokenImpersonation, &token)
	})
	return token, tokenErr
}

// sdFromSDDL parses a SDDL string into a self-relative descriptor.
func sdFromSDDL(sddl string) (*windows.SECURITY_DESCRIPTOR, error) {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return nil, fmt.Errorf("invalid security descriptor %q: %w", sddl, err)
	}
	return sd, nil
}

// sefDACLAutoInherit asks Windows to mark inherited ACEs with the ID flag
// and to set SE_DACL_AUTO_INHERITED, as NTFS does.
const sefDACLAutoInherit = 0x1

func boolArg(b bool) uintptr {
	if b {
		return 1
	}
	return 0
}

// takeDescriptor renders a descriptor allocated by the private object
// security functions as SDDL and frees it.
func takeDescriptor(sd *windows.SECURITY_DESCRIPTOR) string {
	defer func() {
		_, _, _ = procDestroyPrivateObjectSecurity.Call(uintptr(unsafe.Pointer(&sd)))
	}()
	return sd.String()
}

// inheritedSDDL computes the descriptor a new child receives from the
// parent: the inheritable ACEs of the parent become inherited ACEs of the
// child, honouring the OI/CI/IO/NP flags, and the inherited ACEs are
// marked as such so that Explorer and icacls recognise them.
func inheritedSDDL(parentSDDL string, isDir bool) (string, error) {
	parent, err := sdFromSDDL(parentSDDL)
	if err != nil {
		return "", err
	}
	tok, err := impersonationToken()
	if err != nil {
		return "", fmt.Errorf("getting token: %w", err)
	}
	var out *windows.SECURITY_DESCRIPTOR
	r, _, callErr := procCreatePrivateObjectSecurityEx.Call(
		uintptr(unsafe.Pointer(parent)),
		0,
		uintptr(unsafe.Pointer(&out)),
		0, // object type
		boolArg(isDir),
		sefDACLAutoInherit,
		uintptr(tok),
		uintptr(unsafe.Pointer(&fileGenericMapping)),
	)
	if r == 0 {
		return "", fmt.Errorf("CreatePrivateObjectSecurityEx: %w", callErr)
	}
	return takeDescriptor(out), nil
}

// autoInheritSDDL converts the descriptor WinFsp hands to Create, in which
// the inheritable ACEs of the parent were copied without being marked as
// inherited, to the auto-inherit form: matching ACEs get the ID flag.
// Explicit ACEs supplied by the creator are kept as they are.
func autoInheritSDDL(parentSDDL string, created *windows.SECURITY_DESCRIPTOR, isDir bool) (string, error) {
	parent, err := sdFromSDDL(parentSDDL)
	if err != nil {
		return "", err
	}
	var out *windows.SECURITY_DESCRIPTOR
	r, _, callErr := procConvertToAutoInheritPrivateObjectSecurity.Call(
		uintptr(unsafe.Pointer(parent)),
		uintptr(unsafe.Pointer(created)),
		uintptr(unsafe.Pointer(&out)),
		0, // object type
		boolArg(isDir),
		uintptr(unsafe.Pointer(&fileGenericMapping)),
	)
	if r == 0 {
		return "", fmt.Errorf("ConvertToAutoInheritPrivateObjectSecurity: %w", callErr)
	}
	return takeDescriptor(out), nil
}

// mergeSDDL applies the parts of modification selected by info to the
// descriptor current, leaving everything else untouched. This is what
// SetSecurity must do: callers such as the Security tab or icacls send
// a descriptor holding only the parts they change.
func mergeSDDL(currentSDDL string, info windows.SECURITY_INFORMATION, modification *windows.SECURITY_DESCRIPTOR) (string, error) {
	current, err := sdFromSDDL(currentSDDL)
	if err != nil {
		return "", err
	}
	merged, err := winfsp.SetSecurityDescriptor(current, info, modification)
	if err != nil {
		return "", err
	}
	defer func() { _ = winfsp.DeleteSecurityDescriptor(merged) }()
	return merged.String(), nil
}
