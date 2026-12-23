//go:build windows

package winfspacl

import (
	"fmt"

	"github.com/rclone/rclone/cmd/winfspacl/manifest"
	"golang.org/x/sys/windows"
)

func currentPrincipal() (manifest.Principal, error) {
	var token windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_QUERY, &token); err != nil {
		return manifest.Principal{}, fmt.Errorf("opening process token: %w", err)
	}
	defer token.Close()

	user, err := token.GetTokenUser()
	if err != nil {
		return manifest.Principal{}, fmt.Errorf("reading process user SID: %w", err)
	}
	principal := manifest.Principal{User: user.User.Sid.String()}

	groups, err := token.GetTokenGroups()
	if err != nil {
		return manifest.Principal{}, fmt.Errorf("reading process groups: %w", err)
	}
	for _, group := range groups.AllGroups() {
		if group.Sid == nil {
			continue
		}
		sid := group.Sid.String()
		switch {
		case group.Attributes&windows.SE_GROUP_USE_FOR_DENY_ONLY != 0:
			principal.DenyOnly = append(principal.DenyOnly, sid)
		case group.Attributes&windows.SE_GROUP_ENABLED != 0:
			principal.Groups = append(principal.Groups, sid)
		}
	}
	return principal, nil
}
