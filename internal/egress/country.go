package egress

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

// probe checks UDP and, only if requested, the HTTPS exit country through
// the very same SOCKS endpoint. They share one deadline: a lost DNS probe
// must not consume the country check's entire budget.
func (e *Egress) probe(ctx context.Context, addr string) CheckResult {
	opt := e.checkOptions()
	if e.sel.CountryURL == "" {
		return e.checkFn(ctx, addr, opt)
	}
	ctx, cancel := context.WithTimeout(ctx, opt.Timeout)
	defer cancel()
	udp := make(chan CheckResult, 1)
	go func() { udp <- e.checkFn(ctx, addr, opt) }()
	transport := &http.Transport{
		Proxy:             http.ProxyURL(&url.URL{Scheme: "socks5", Host: addr}),
		DisableKeepAlives: true,
	}
	country, err := queryCountry(ctx, e.sel.CountryURL, transport)
	return checkCountry(<-udp, e.sel.Country, country, err)
}

func checkCountry(res CheckResult, expected, observed string, err error) CheckResult {
	res.ObservedCountry = observed
	if !res.OK {
		return res
	}
	switch {
	case err != nil:
		res.OK, res.Error = false, err.Error()
	case observed != expected:
		res.OK = false
		res.Error = fmt.Sprintf("exit country %s, expected %s", observed, expected)
	}
	return res
}

func queryCountry(ctx context.Context, endpoint string, transport http.RoundTripper) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.Hostname() == "" || req.URL.User != nil {
		return "", errors.New("invalid HTTPS country endpoint")
	}
	// Do not follow redirects, log the URL, or pass through arbitrary bodies.
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Do(req)
	if err != nil {
		return "", errors.New("exit country lookup failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("exit country lookup HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 33))
	code := strings.TrimSpace(string(body))
	if err != nil || len(body) > 32 || len(code) != 2 || strings.Trim(code, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return "", errors.New("invalid exit country response")
	}
	return strings.ToUpper(code), nil
}
