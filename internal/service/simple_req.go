package service

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

func simpleReq[T any](client *http.Client, ctx context.Context, url string, headers map[string]string) (*T, error) {
	res, _, err := simpleReqWithHeaders[T](client, ctx, url, headers)
	return res, err
}

func simpleReqWithHeaders[T any](client *http.Client, ctx context.Context, url string, headers map[string]string) (*T, http.Header, error) {
	var decodedRes T

	req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
	if err != nil {
		return nil, nil, err
	}

	for key, value := range headers {
		req.Header.Add(key, value)
	}

	res, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode >= 300 {
		body, err := io.ReadAll(res.Body)
		if err != nil {
			return nil, nil, fmt.Errorf("request failed with status: %s", res.Status)
		}
		return nil, nil, fmt.Errorf("request failed with status: %s and body: %s", res.Status, body)
	}

	body, err := io.ReadAll(res.Body)
	if err != nil {
		return nil, nil, err
	}

	err = json.Unmarshal(body, &decodedRes)
	if err != nil {
		return nil, nil, err
	}

	return &decodedRes, res.Header, nil
}
