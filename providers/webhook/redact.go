package webhook

import (
	"cmp"
	"encoding/base64"
	"errors"
	"net/url"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/maxfield-allison/dnsweaver/pkg/httputil"
)

// The reconciler logs the client's errors, and a receiver or a proxy in front
// of it can echo a request back. Text that did not originate here is therefore
// cleaned before it reaches an error.

// maxErrorText bounds, in bytes, the outside text one error carries.
const maxErrorText = 512

// credentials lists every form of the configured credentials that an echo could
// carry, longest first so that a part never breaks up the match of a whole.
func credentials(baseURL, authToken string) []string {
	var secrets []string
	if token := strings.TrimSpace(authToken); token != "" {
		secrets = append(secrets, token)
		if scheme, rest, found := strings.Cut(token, " "); found {
			rest = strings.TrimSpace(rest)
			secrets = append(secrets, rest)
			if strings.EqualFold(scheme, "Basic") {
				// An undecodable value is still redacted as it is.
				if pair, err := base64.StdEncoding.DecodeString(rest); err == nil {
					_, password, _ := strings.Cut(string(pair), ":")
					secrets = append(secrets, string(pair), password)
				}
			}
		}
	}
	// net/http sends user information in the URL as basic authentication. An
	// unparseable URL sends nothing, and its parse error is never reported.
	if u, err := url.Parse(baseURL); err == nil && u.User != nil {
		name := u.User.Username()
		password, _ := u.User.Password()
		secrets = append(secrets, base64.StdEncoding.EncodeToString([]byte(name+":"+password)))
		if password == "" {
			// A name alone is how some services take a token.
			secrets = append(secrets, name)
		} else {
			_, escaped, _ := strings.Cut(u.User.String(), ":")
			secrets = append(secrets, password, escaped)
		}
	}
	slices.SortStableFunc(secrets, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
	return secrets
}

// clean makes outside text safe to put in an error: no control or invisible
// characters, no configured credential, and at most maxErrorText bytes.
func (c *Client) clean(text string) string {
	// Strip first: a character hidden inside an echoed credential would
	// otherwise keep it from matching.
	text = strings.Map(func(r rune) rune {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, text)
	text = httputil.RedactRequestError(errors.New(text), c.secrets...).Error()
	if len(text) <= maxErrorText {
		return text
	}
	end := maxErrorText
	for end > 0 && !utf8.RuneStart(text[end]) {
		end--
	}
	return text[:end] + "..."
}

// safeError is err with its message cleaned. It still unwraps to err.
func (c *Client) safeError(err error) error {
	// RedactRequestError also drops user information and the query from a URL.
	message := c.clean(httputil.RedactRequestError(err, c.secrets...).Error())
	if message == err.Error() {
		return err
	}
	return &cleanedError{message: message, cause: err}
}

type cleanedError struct {
	message string
	cause   error
}

func (e *cleanedError) Error() string { return e.message }
func (e *cleanedError) Unwrap() error { return e.cause }

// safeURL is raw without user information or a query, for a log line.
func safeURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "invalid URL"
	}
	u.User, u.RawQuery, u.ForceQuery = nil, "", false
	return u.String()
}
