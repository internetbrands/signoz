package ldappasswordauthn

import (
	"context"
	"log/slog"
	"os"
	"strings"

	"github.com/SigNoz/signoz/pkg/authn"
	"github.com/SigNoz/signoz/pkg/authz"
	"github.com/SigNoz/signoz/pkg/errors"
	"github.com/SigNoz/signoz/pkg/factory"
	"github.com/SigNoz/signoz/pkg/ldap"
	"github.com/SigNoz/signoz/pkg/modules/authdomain"
	"github.com/SigNoz/signoz/pkg/modules/user"
	"github.com/SigNoz/signoz/pkg/types"
	"github.com/SigNoz/signoz/pkg/types/authtypes"
	"github.com/SigNoz/signoz/pkg/types/coretypes"
	"github.com/SigNoz/signoz/pkg/valuer"
)

var _ authn.PasswordAuthN = (*AuthN)(nil)

type AuthN struct {
	settings   factory.ScopedProviderSettings
	authDomain authdomain.Module
	userGetter user.Getter
	userSetter user.Setter
	authz      authz.AuthZ
}

func New(providerSettings factory.ProviderSettings, authDomain authdomain.Module, userGetter user.Getter, userSetter user.Setter, authz authz.AuthZ) *AuthN {
	settings := factory.NewScopedProviderSettings(providerSettings, "github.com/SigNoz/signoz/pkg/authn/passwordauthn/ldappasswordauthn")

	return &AuthN{
		settings:   settings,
		authDomain: authDomain,
		userGetter: userGetter,
		userSetter: userSetter,
		authz:      authz,
	}
}

func (a *AuthN) Authenticate(ctx context.Context, identifier string, password string, orgID valuer.UUID) (*authtypes.Identity, error) {
	authDomain, ldapConfig, err := a.getLDAPDomain(ctx, identifier, orgID)
	if err != nil {
		return nil, err
	}

	ldapClient, err := ldap.NewClient(ldapConfig)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeInternal, errors.CodeInternal, "failed to create LDAP client")
	}

	ldapAttrs, err := ldapClient.Authenticate(identifier, password)
	if err != nil {
		return nil, err
	}

	// Accept login with either email or username
	if !strings.EqualFold(ldapAttrs.Email, identifier) && !strings.EqualFold(ldapAttrs.Username, identifier) {
		return nil, errors.Newf(errors.TypeInvalidInput, errors.CodeInvalidInput, "LDAP identity mismatch: expected %s or %s", ldapAttrs.Email, ldapAttrs.Username)
	}

	ldapEmail, err := valuer.NewEmail(ldapAttrs.Email)
	if err != nil {
		return nil, errors.Wrapf(err, errors.TypeInvalidInput, errors.CodeInvalidInput, "invalid email from LDAP: %s", ldapAttrs.Email)
	}

	displayName := ldapAttrs.DisplayName
	if displayName == "" {
		displayName = ldapAttrs.Username
	}

	newUser, err := types.NewUser(displayName, ldapEmail, orgID, types.UserStatusActive)
	if err != nil {
		return nil, err
	}

	// GetOrCreateUser grants nothing when the role slice is empty; RoleNamesFor never returns an empty slice.
	roleNames := RoleNamesFor(authDomain, ldapAttrs)

	createdUser, err := a.userSetter.GetOrCreateUser(ctx, newUser, user.WithRoleNames(roleNames))
	if err != nil {
		return nil, err
	}

	if err := a.healRolelessUser(ctx, createdUser, roleNames); err != nil {
		return nil, err
	}

	return authtypes.NewPrincipalUserIdentity(createdUser.ID, orgID, ldapEmail, authtypes.IdentNProviderTokenizer), nil
}

// RoleNamesFor resolves roles through the domain's RoleMapping: group mappings keyed by LDAP
// group CN, then the default role, then signoz-viewer. A nil domain or mapping yields
// signoz-viewer. The result is never empty.
func RoleNamesFor(authDomain *authtypes.AuthDomain, ldapAttrs *authtypes.LdapUserAttributes) []string {
	var roleMapping *authtypes.RoleMapping
	if authDomain != nil {
		roleMapping = authDomain.RoleMapping()
	}

	identity := &authtypes.CallbackIdentity{}
	if ldapAttrs != nil {
		identity.Groups = ldapAttrs.Groups
	}

	// LDAP has no role claim, so a role attribute never exists.
	roleNames := roleMapping.NewRolesFromCallbackIdentity(identity, false)
	if len(roleNames) == 0 {
		return []string{authtypes.SigNozViewerRoleName}
	}

	return roleNames
}

// healRolelessUser grants roleNames to a non-root user that has no roles at all. GetOrCreateUser
// returns an existing user untouched, and a user without roles cannot use the UI. Both writes
// are idempotent and match what impluser.setter.CreateUser does for a new user.
func (a *AuthN) healRolelessUser(ctx context.Context, existingUser *types.User, roleNames []string) error {
	if existingUser == nil || existingUser.IsRoot {
		return nil
	}

	userRoles, err := a.userGetter.GetRolesByUserID(ctx, existingUser.ID)
	if err != nil {
		return err
	}

	if len(userRoles) > 0 {
		return nil
	}

	a.settings.Logger().InfoContext(ctx, "ldap: user has no roles, granting default roles",
		slog.String("user_id", existingUser.ID.StringValue()),
		slog.String("email", existingUser.Email.StringValue()),
		slog.Any("roles", roleNames),
	)

	subject := authtypes.MustNewSubject(coretypes.NewResourceUser(), existingUser.ID.StringValue(), existingUser.OrgID, nil)
	if err := a.authz.Grant(ctx, existingUser.OrgID, roleNames, subject); err != nil {
		return err
	}

	return a.userSetter.UpdateUserRoles(ctx, existingUser.OrgID, existingUser.ID, roleNames)
}

// getLDAPDomain finds the enabled LDAP auth domain (and its config) for the given orgID.
// For username-based login (no "@"), falls back to the SIGNOZ_SSO_DEFAULT_DOMAIN env var.
func (a *AuthN) getLDAPDomain(ctx context.Context, identifier string, orgID valuer.UUID) (*authtypes.AuthDomain, *authtypes.LdapConfig, error) {
	domains, err := a.authDomain.ListByOrgID(ctx, orgID)
	if err != nil {
		return nil, nil, err
	}

	for _, domain := range domains {
		if domain.Enabled() && domain.Kind() == authtypes.AuthNProviderLDAP {
			if ldapConfig, err := domain.Config().LdapConfig(); err == nil {
				return domain, &ldapConfig, nil
			}
		}
	}

	// For username-based login, try the default SSO domain env var
	if !strings.Contains(identifier, "@") {
		defaultDomainName := os.Getenv("SIGNOZ_SSO_DEFAULT_DOMAIN")
		if defaultDomainName != "" {
			domain, err := a.authDomain.GetByNameAndOrgID(ctx, defaultDomainName, orgID)
			if err == nil && domain.Enabled() && domain.Kind() == authtypes.AuthNProviderLDAP {
				if ldapConfig, err := domain.Config().LdapConfig(); err == nil {
					return domain, &ldapConfig, nil
				}
			}
		}
	}

	return nil, nil, errors.New(errors.TypeNotFound, errors.CodeNotFound, "no LDAP configuration found for this organization")
}
