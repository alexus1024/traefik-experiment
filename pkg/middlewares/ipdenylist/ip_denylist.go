package ipdenylist

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/rs/zerolog/log"
	"github.com/traefik/traefik/v3/pkg/config/dynamic"
	"github.com/traefik/traefik/v3/pkg/ip"
	"github.com/traefik/traefik/v3/pkg/middlewares"
	"github.com/traefik/traefik/v3/pkg/middlewares/observability"
)

const (
	typeName = "IPDenyLister"
)

// ipDenyLister is a middleware that blocks requests from IPs in a deny list.
type ipDenyLister struct {
	next             http.Handler
	denyLister       *ip.Checker
	strategy         ip.Strategy
	name             string
	rejectStatusCode int
}

// New builds a new IPDenyLister given a list of CIDR-Strings to deny.
func New(ctx context.Context, next http.Handler, config dynamic.IPDenyList, name string) (http.Handler, error) {
	logger := middlewares.GetLogger(ctx, name, typeName)
	logger.Debug().Msg("Creating middleware")

	if len(config.SourceRange) == 0 {
		return nil, errors.New("sourceRange is empty, IPDenyLister not created")
	}

	rejectStatusCode := config.RejectStatusCode
	if rejectStatusCode == 0 {
		rejectStatusCode = http.StatusForbidden
	} else if http.StatusText(rejectStatusCode) == "" {
		return nil, fmt.Errorf("invalid HTTP status code %d", rejectStatusCode)
	}

	checker, err := ip.NewChecker(config.SourceRange)
	if err != nil {
		return nil, fmt.Errorf("cannot parse CIDRs %s: %w", config.SourceRange, err)
	}

	strategy, err := config.IPStrategy.Get()
	if err != nil {
		return nil, err
	}

	logger.Debug().Msgf("Setting up IPDenyLister with sourceRange: %s", config.SourceRange)

	return &ipDenyLister{
		strategy:         strategy,
		denyLister:       checker,
		next:             next,
		name:             name,
		rejectStatusCode: rejectStatusCode,
	}, nil
}

func (dl *ipDenyLister) GetTracingInformation() (string, string) {
	return dl.name, typeName
}

func (dl *ipDenyLister) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	logger := middlewares.GetLogger(req.Context(), dl.name, typeName)
	ctx := logger.WithContext(req.Context())

	clientIP := dl.strategy.GetIP(req)
	err := dl.denyLister.IsAuthorized(clientIP)
	if err == nil {
		// IP is in the deny list — block it.
		logger.Debug().Msgf("Rejecting denied IP %s", clientIP)
		observability.SetStatusErrorf(req.Context(), "Rejecting denied IP %s", clientIP)
		reject(ctx, dl.rejectStatusCode, rw)
		return
	}
	logger.Debug().Msgf("Accepting IP %s", clientIP)

	dl.next.ServeHTTP(rw, req)
}

func reject(ctx context.Context, statusCode int, rw http.ResponseWriter) {
	rw.WriteHeader(statusCode)
	_, err := rw.Write([]byte(http.StatusText(statusCode)))
	if err != nil {
		log.Ctx(ctx).Error().Err(err).Send()
	}
}
