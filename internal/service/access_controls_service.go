package service

import (
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"unicode"

	"github.com/tinyauthapp/tinyauth/internal/model"
	"github.com/tinyauthapp/tinyauth/internal/utils/logger"
	"go.uber.org/dig"
)

type LabelProvider interface {
	Lookup(locator func(name string, app *model.App)) error
}

type AccessControlsService struct {
	log           *logger.Logger
	config        *model.Config
	runtime       *model.RuntimeConfig
	labelProvider LabelProvider
	pathAllow     map[string]bool
	pathDeny      map[string]bool
}

type AccessControlServiceInput struct {
	dig.In

	Log           *logger.Logger
	Config        *model.Config
	Runtime       *model.RuntimeConfig
	LabelProvider LabelProvider `optional:"true"`
}

func NewAccessControlsService(i AccessControlServiceInput) (*AccessControlsService, error) {
	allow, err := newACLPathSet(i.Config.Auth.ACLs.PathAllow)
	if err != nil {
		return nil, fmt.Errorf("invalid ACL pathAllow: %w", err)
	}

	deny, err := newACLPathSet(i.Config.Auth.ACLs.PathDeny)
	if err != nil {
		return nil, fmt.Errorf("invalid ACL pathDeny: %w", err)
	}

	service := &AccessControlsService{
		log:           i.Log,
		config:        i.Config,
		runtime:       i.Runtime,
		labelProvider: i.LabelProvider,
		pathAllow:     allow,
		pathDeny:      deny,
	}

	for name, app := range i.Config.Apps {
		err := service.ensureACLPaths(&app)
		if err != nil {
			return nil, fmt.Errorf("app %q: %w", name, err)
		}
	}

	return service, nil
}

func ensureAscii(str string) bool {
	for i := 0; i < len(str); i++ {
		if str[i] > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func normalizeDomain(domain string) string {
	if host, _, err := net.SplitHostPort(domain); err == nil {
		domain = host
	}
	domain = strings.TrimRight(domain, ".")
	return strings.ToLower(domain)
}

func newACLPathSet(paths []string) (map[string]bool, error) {
	set := make(map[string]bool, len(paths))
	for _, path := range paths {
		if path == "" {
			continue
		}

		abs, err := filepath.Abs(path)
		if err != nil {
			return nil, fmt.Errorf("can't get absolute path of %q: %w", path, err)
		}
		set[abs] = true
	}

	return set, nil
}

func (service *AccessControlsService) pathAllowed(path string) bool {
	allowed := len(service.pathAllow) == 0
	// Check the file itself and one parent per path separator.
	levels := strings.Count(path, string(filepath.Separator)) + 1
	for range levels {
		if service.pathDeny[path] {
			return false
		}

		allowed = allowed || service.pathAllow[path]
		path = filepath.Dir(path)
	}

	return allowed
}

func (service *AccessControlsService) ensureACLPaths(app *model.App) error {
	file := app.Response.BasicAuth.PasswordFile
	if file == "" || (len(service.pathAllow) == 0 && len(service.pathDeny) == 0) {
		return nil
	}

	abs, err := filepath.Abs(file)
	if err != nil {
		return fmt.Errorf("can't get absolute path of %q: %w", file, err)
	}

	if !service.pathAllowed(abs) {
		return fmt.Errorf("access denied for %s", abs)
	}

	return nil
}

func (service *AccessControlsService) getACLs(domain string, lookup func(locator func(name string, app *model.App)) error) (*model.App, error) {
	if !ensureAscii(domain) {
		return nil, errors.New("domain contains non-ascii characters")
	}

	normalizedDomain := normalizeDomain(domain)

	if !strings.HasSuffix(normalizedDomain, "."+service.runtime.CookieDomain) && normalizedDomain != service.runtime.CookieDomain {
		return nil, fmt.Errorf("domain does not match cookie domain, expected %s (or a subdomain), got %s", service.runtime.CookieDomain, domain)
	}

	var domainMatches []model.App
	var nameMatches []model.App

	locatorFunc := func(name string, app *model.App) {
		if app.Config.Domain != "" {
			if !ensureAscii(app.Config.Domain) {
				service.log.App.Warn().Str("name", name).Str("domain", app.Config.Domain).Msg("Domain contains non-ascii characters, skipping")
				return
			}
			if normalizedDomain == normalizeDomain(app.Config.Domain) {
				service.log.App.Debug().Str("name", name).Msg("Found matching container by domain")
				domainMatches = append(domainMatches, *app)
				return
			}
			return
		}
		if strings.HasPrefix(normalizedDomain, strings.ToLower(name+".")) {
			service.log.App.Debug().Str("name", name).Msg("Found matching container by app name")
			nameMatches = append(nameMatches, *app)
		}
	}

	err := lookup(locatorFunc)
	if err != nil {
		return nil, fmt.Errorf("can't lookup app %s: %w", normalizedDomain, err)
	}

	if len(domainMatches) > 0 {
		if len(domainMatches) > 1 {
			return nil, fmt.Errorf("domain matched multiple apps, use explicit domain config")
		}
		service.log.App.Debug().Str("domain", domain).Msg("Found matching app by domain")
		return &domainMatches[0], nil
	}

	if len(nameMatches) > 0 {
		if len(nameMatches) > 1 {
			return nil, fmt.Errorf("domain matched multiple apps by name prefix, use explicit domain config")
		}
		service.log.App.Debug().Str("domain", domain).Msg("Found matching app by app name")
		return &nameMatches[0], nil
	}

	return nil, nil
}

func (service *AccessControlsService) lookupStaticACLs(domain string) (*model.App, error) {
	return service.getACLs(domain, func(locator func(name string, app *model.App)) error {
		for app, config := range service.config.Apps {
			locator(app, &config)
		}
		return nil
	})
}

func (service *AccessControlsService) GetAccessControls(domain string) (*model.App, error) {
	app, err := service.lookupStaticACLs(domain)
	if err != nil {
		return nil, err
	}

	if app != nil {
		service.log.App.Debug().Msg("Using static ACLs for app")
		return app, nil
	}

	if service.labelProvider == nil {
		return nil, nil
	}

	app, err = service.getACLs(domain, service.labelProvider.Lookup)
	if err != nil || app == nil {
		return nil, err
	}

	err = service.ensureACLPaths(app)
	if err != nil {
		return nil, err
	}

	return app, nil
}
