package service

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/tinyauthapp/tinyauth/internal/model"
)

type GithubEmailResponse []struct {
	Email    string `json:"email"`
	Primary  bool   `json:"primary"`
	Verified bool   `json:"verified"`
}

type GithubUserinfoResponse struct {
	Login string `json:"login"`
	Name  string `json:"name"`
	ID    int    `json:"id"`
}

type GithubOrgResponse []struct {
	Login string `json:"login"`
	ID    int    `json:"id"`
}

type GithubTeamResponse []struct {
	Slug string `json:"slug"`
	ID   int    `json:"id"`
	Org  struct {
		Login string `json:"login"`
		ID    int    `json:"id"`
	} `json:"organization"`
}

func defaultExtractor(client *http.Client, ctx context.Context, url string, mapClaims MapClaims) (*model.Claims, error) {
	claims, err := simpleReq[map[string]any](client, ctx, url, nil)
	if err != nil {
		return nil, err
	}
	return new(mapClaims(*claims)), nil
}

func githubExtractor(client *http.Client, ctx context.Context, _ string, _ MapClaims) (*model.Claims, error) {
	var user model.Claims

	userInfo, err := simpleReq[GithubUserinfoResponse](client, ctx, "https://api.github.com/user", map[string]string{
		"accept": "application/vnd.github+json",
	})
	if err != nil {
		return nil, err
	}

	userEmails, err := simpleReq[GithubEmailResponse](client, ctx, "https://api.github.com/user/emails", map[string]string{
		"accept": "application/vnd.github+json",
	})
	if err != nil {
		return nil, err
	}

	if len(*userEmails) == 0 {
		return nil, errors.New("no emails found")
	}

	for _, email := range *userEmails {
		if email.Primary && email.Verified {
			user.Email = email.Email
			break
		}
	}

	// Use first available email if no primary email was found
	if user.Email == "" {
		for _, email := range *userEmails {
			if email.Verified {
				user.Email = email.Email
				break
			}
		}
	}

	if user.Email == "" {
		return nil, errors.New("no verified email found")
	}

	orgList, orgErr := githubPaginatedReq[GithubOrgResponse](client, ctx, "https://api.github.com/user/orgs", map[string]string{
		"accept": "application/vnd.github+json",
	})

	teamList, teamErr := githubPaginatedReq[GithubTeamResponse](client, ctx, "https://api.github.com/user/teams", map[string]string{
		"accept": "application/vnd.github+json",
	})

	groups := make([]any, 0, len(orgList)+len(teamList))

	if orgErr == nil {
		for _, org := range orgList {
			groups = append(groups, org.Login)
		}
	}

	if teamErr == nil {
		for _, team := range teamList {
			groups = append(groups, team.Org.Login+":"+team.Slug)
		}
	}

	user.PreferredUsername = userInfo.Login
	user.Name = userInfo.Name
	user.Sub = strconv.Itoa(userInfo.ID)
	user.EmailVerified = true
	user.Groups = groups

	return &user, nil
}

func githubPaginatedReq[T ~[]E, E any](client *http.Client, ctx context.Context, url string, headers map[string]string) (T, error) {
	var all T
	nextURL := url

	for nextURL != "" {
		page, respHeaders, err := simpleReqWithHeaders[T](client, ctx, nextURL, headers)
		if err != nil {
			return nil, err
		}

		all = append(all, (*page)...)
		nextURL = githubNextLink(respHeaders.Get("Link"))
	}

	return all, nil
}

func githubNextLink(linkHeader string) string {
	for _, part := range strings.Split(linkHeader, ",") {
		segments := strings.Split(strings.TrimSpace(part), ";")
		if len(segments) < 2 {
			continue
		}

		target := strings.TrimSpace(segments[0])
		if !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}

		for _, param := range segments[1:] {
			pieces := strings.SplitN(strings.TrimSpace(param), "=", 2)
			if len(pieces) != 2 {
				continue
			}

			if strings.EqualFold(strings.TrimSpace(pieces[0]), "rel") && strings.Trim(strings.TrimSpace(pieces[1]), `"`) == "next" {
				return target[1 : len(target)-1]
			}
		}
	}

	return ""
}
