package ldappasswordauthn

import (
	"testing"

	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newLDAPAuthDomain(t *testing.T, roleMappingJSON string) *authtypes.AuthDomain {
	t.Helper()

	data := `{"enabled":true,"config":{"kind":"ldap","spec":{"serverUrl":"ldap://example.test","userBaseDn":"dc=example,dc=test"}}`
	if roleMappingJSON != "" {
		data += `,"roleMapping":` + roleMappingJSON
	}
	data += `}`

	authDomain, err := authtypes.NewAuthDomainFromStorableAuthDomain(&authtypes.StorableAuthDomain{Name: "example.test", Data: data})
	require.NoError(t, err)

	return authDomain
}

func TestRoleNamesFor(t *testing.T) {
	testCases := []struct {
		name          string
		authDomain    *authtypes.AuthDomain
		ldapAttrs     *authtypes.LdapUserAttributes
		expectedRoles []string
	}{
		{
			name:          "nil domain and attrs fall back to viewer",
			authDomain:    nil,
			ldapAttrs:     nil,
			expectedRoles: []string{authtypes.SigNozViewerRoleName},
		},
		{
			name:          "domain without role mapping falls back to viewer",
			authDomain:    newLDAPAuthDomain(t, ""),
			ldapAttrs:     &authtypes.LdapUserAttributes{Groups: []string{"IKEAdmins"}},
			expectedRoles: []string{authtypes.SigNozViewerRoleName},
		},
		{
			name:          "default role is used when no group matches",
			authDomain:    newLDAPAuthDomain(t, `{"defaultRole":"signoz-editor","groupMappings":{"IKEAdmins":"signoz-admin"}}`),
			ldapAttrs:     &authtypes.LdapUserAttributes{Groups: []string{"SomeOtherGroup"}},
			expectedRoles: []string{authtypes.SigNozEditorRoleName},
		},
		{
			name:          "group CN mapping wins over default role",
			authDomain:    newLDAPAuthDomain(t, `{"defaultRole":"signoz-viewer","groupMappings":{"IKEAdmins":"signoz-admin","IKEDevelopers":"signoz-editor"}}`),
			ldapAttrs:     &authtypes.LdapUserAttributes{Groups: []string{"IKEDevelopers", "IKEAdmins", "Unmapped"}},
			expectedRoles: []string{authtypes.SigNozEditorRoleName, authtypes.SigNozAdminRoleName},
		},
		{
			name:          "empty role mapping object falls back to viewer",
			authDomain:    newLDAPAuthDomain(t, `{}`),
			ldapAttrs:     &authtypes.LdapUserAttributes{},
			expectedRoles: []string{authtypes.SigNozViewerRoleName},
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			roles := RoleNamesFor(tc.authDomain, tc.ldapAttrs)
			require.NotEmpty(t, roles)
			assert.Equal(t, tc.expectedRoles, roles)
		})
	}
}
