package ipfilter

import (
	"context"
	"fmt"
	"net/http"

	"github.com/rs/zerolog/log"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/ip"
	"github.com/traefik/traefik/v3/pkg/middlewares"
	"github.com/traefik/traefik/v3/pkg/middlewares/observability"
)

const typeName = "IPFilter"

type ipFilter struct {
	next             http.Handler
	allowChecker     *ip.Checker
	denyChecker      *ip.Checker
	strategy         ip.Strategy
	defaultAllow     bool
	rejectStatusCode int
	name             string
}

// New creates a new IPFilter middleware.
func New(ctx context.Context, next http.Handler, config dynamic.IPFilter, name string) (http.Handler, error) {
	logger := middlewares.GetLogger(ctx, name, typeName)
	logger.Debug().Msg("Creating middleware")

	if len(config.AllowList) == 0 && len(config.DenyList) == 0 {
		return nil, fmt.Errorf("ipFilter: at least one of allowList or denyList must be set")
	}

	rejectStatusCode := config.RejectStatusCode
	if rejectStatusCode == 0 {
		rejectStatusCode = http.StatusForbidden
	} else if http.StatusText(rejectStatusCode) == "" {
		return nil, fmt.Errorf("ipFilter: invalid HTTP status code %d", rejectStatusCode)
	}

	defaultAction := config.DefaultAction
	if defaultAction == "" {
		if len(config.AllowList) > 0 {
			defaultAction = "deny"
		} else {
			defaultAction = "allow"
		}
	} else if defaultAction != "allow" && defaultAction != "deny" {
		return nil, fmt.Errorf("ipFilter: invalid defaultAction %q, must be allow or deny", defaultAction)
	}

	var allowChecker *ip.Checker
	if len(config.AllowList) > 0 {
		var err error
		allowChecker, err = ip.NewChecker(config.AllowList)
		if err != nil {
			return nil, fmt.Errorf("ipFilter: cannot parse allowList CIDRs %v: %w", config.AllowList, err)
		}
	}

	var denyChecker *ip.Checker
	if len(config.DenyList) > 0 {
		var err error
		denyChecker, err = ip.NewChecker(config.DenyList)
		if err != nil {
			return nil, fmt.Errorf("ipFilter: cannot parse denyList CIDRs %v: %w", config.DenyList, err)
		}
	}

	strategy, err := config.IPStrategy.Get()
	if err != nil {
		return nil, err
	}

	logger.Debug().Msgf("Setting up IPFilter allowList=%v denyList=%v defaultAction=%s", config.AllowList, config.DenyList, defaultAction)

	return &ipFilter{
		next:             next,
		allowChecker:     allowChecker,
		denyChecker:      denyChecker,
		strategy:         strategy,
		defaultAllow:     defaultAction == "allow",
		rejectStatusCode: rejectStatusCode,
		name:             name,
	}, nil
}

func (f *ipFilter) GetTracingInformation() (string, string) {
	return f.name, typeName
}

func (f *ipFilter) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	logger := middlewares.GetLogger(req.Context(), f.name, typeName)
	ctx := logger.WithContext(req.Context())

	clientIP := f.strategy.GetIP(req)

	if clientIP == "" {
		logger.Debug().Msg("Empty client IP, applying default action")
		if !f.defaultAllow {
			observability.SetStatusErrorf(req.Context(), "Rejecting empty client IP")
			reject(ctx, f.rejectStatusCode, rw)
			return
		}
		f.next.ServeHTTP(rw, req)
		return
	}

	if f.denyChecker != nil {
		if err := f.denyChecker.IsAuthorized(clientIP); err == nil {
			logger.Debug().Msgf("Denying IP %s: matched denyList", clientIP)
			observability.SetStatusErrorf(req.Context(), "Denying IP %s: matched denyList", clientIP)
			reject(ctx, f.rejectStatusCode, rw)
			return
		}
	}

	if f.allowChecker != nil {
		if err := f.allowChecker.IsAuthorized(clientIP); err == nil {
			logger.Debug().Msgf("Allowing IP %s: matched allowList", clientIP)
			f.next.ServeHTTP(rw, req)
			return
		}
	}

	if f.defaultAllow {
		logger.Debug().Msgf("Allowing IP %s: no list matched, default allow", clientIP)
		f.next.ServeHTTP(rw, req)
		return
	}

	logger.Debug().Msgf("Denying IP %s: no list matched, default deny", clientIP)
	observability.SetStatusErrorf(req.Context(), "Denying IP %s: no list matched, default deny", clientIP)
	reject(ctx, f.rejectStatusCode, rw)
}

func reject(ctx context.Context, statusCode int, rw http.ResponseWriter) {
	rw.WriteHeader(statusCode)
	_, err := rw.Write([]byte(http.StatusText(statusCode)))
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Send()
	}
}
