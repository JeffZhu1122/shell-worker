package main

import (
    "bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
)

var (
	allowedIps = []string{"38.60.91.9", "107.148.176.87"} // Allowed IPs
	validKey   = "zJ4sS2vI9aH1lX3pC9xQ1qP9cN8eC9lM"       // Replace with your valid key

	enableIps = false
	enableKey = true
)

type RequestData struct {
	Key string `json:"key"`
	URL string `json:"url"`
}

// WorkerRequest supports relaying arbitrary HTTP requests (used by shell)
type WorkerRequest struct {
    URL     string            `json:"url"`
    Key     string            `json:"key"`
    Method  string            `json:"method"`
    Headers map[string]string `json:"headers"`
    Body    []byte            `json:"body"`
}

func main() {
	http.HandleFunc("/", handleRequest)
	log.Println("Server started on :8080")
	log.Fatal(http.ListenAndServe(":8080", nil))
}

func handleRequest(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")

	if r.Method != http.MethodPost {
		http.Error(w, `{"success": false, "error": "Only POST method is allowed"}`, http.StatusMethodNotAllowed)
		return
	}

    body, err := io.ReadAll(r.Body)
    if err != nil {
        http.Error(w, `{"success": false, "error": "Invalid JSON"}`, http.StatusBadRequest)
        return
    }

    // First, try to parse as WorkerRequest (shell worker payload)
    var workerReq WorkerRequest
    _ = json.Unmarshal(body, &workerReq)

    // Identify worker payload if method/headers/body present
    isWorkerPayload := workerReq.Method != "" || workerReq.Headers != nil || len(workerReq.Body) > 0

    if isWorkerPayload {
        // Key / IP checks
        if enableKey {
            if validKey == "your_secret_key" {
                http.Error(w, `{"success": false, "error": "Please set a valid key"}`, http.StatusForbidden)
                return
            }
            if workerReq.Key != validKey {
                http.Error(w, `{"success": false, "error": "Unauthorized key"}`, http.StatusForbidden)
                return
            }
        }

        if enableIps {
            ip := getClientIP(r)
            if !contains(allowedIps, ip) {
                http.Error(w, `{"success": false, "error": "Unauthorized IP"}`, http.StatusForbidden)
                return
            }
        }

        if workerReq.URL == "" {
            http.Error(w, `{"success": false, "error": "URL not provided"}`, http.StatusBadRequest)
            return
        }

        // Allow both http and https for worker forwarding

		method := workerReq.Method
        if method == "" {
            method = http.MethodGet
        }

        // Build outbound request
        outboundReq, err := http.NewRequest(method, workerReq.URL, bytes.NewReader(workerReq.Body))
        if err != nil {
            http.Error(w, `{"success": false, "error": "Failed to create outbound request"}`, http.StatusBadRequest)
            return
        }
        // Apply headers
        for k, v := range workerReq.Headers {
            outboundReq.Header.Set(k, v)
        }

		// Log outbound request details
		log.Printf("[Worker] Forwarding request: %s %s", method, workerReq.URL)
		if hdrJson, err := json.Marshal(workerReq.Headers); err == nil {
			log.Printf("[Worker] Outbound headers: %s", string(hdrJson))
		} else {
			log.Printf("[Worker] Outbound headers: <failed to marshal>")
		}
		log.Printf("[Worker] Outbound body (%d bytes): %s", len(workerReq.Body), string(workerReq.Body))

        client := &http.Client{Timeout: 30 * 1_000_000_000}
		resp, err := client.Do(outboundReq)
		if err != nil {
			log.Printf("[Worker] Outbound request error: %v", err)
			http.Error(w, `{"success": false, "error": "Failed to fetch resource"}`, http.StatusBadGateway)
			return
		}

		// Read response body for logging and then relay
		respBody, readErr := io.ReadAll(resp.Body)
		if resp.Body != nil { defer resp.Body.Close() }

		// Log response details
		log.Printf("[Worker] Response status: %d", resp.StatusCode)
		respHdr := map[string][]string(resp.Header)
		if hdrJson, mErr := json.Marshal(respHdr); mErr == nil {
			log.Printf("[Worker] Response headers: %s", string(hdrJson))
		} else {
			log.Printf("[Worker] Response headers: <failed to marshal>")
		}
		if readErr == nil {
			log.Printf("[Worker] Response body (%d bytes): %s", len(respBody), string(respBody))
		} else {
			log.Printf("[Worker] Response body read error: %v", readErr)
		}

		if resp.StatusCode >= 400 {
			// Keep existing behavior (generic error to client), only log details above
			http.Error(w, `{"success": false, "error": "Failed to fetch resource"}`, http.StatusBadGateway)
			return
		}

        // Mirror headers from upstream
        for k, v := range resp.Header {
            for _, val := range v {
                w.Header().Add(k, val)
            }
        }
        w.Header().Set("Access-Control-Allow-Origin", "*")

		w.WriteHeader(resp.StatusCode)
		if respBody != nil {
			_, _ = w.Write(respBody)
		}
        return
    }

    // Fallback to legacy payload {key, url}
    var requestData RequestData
    if json.Unmarshal(body, &requestData) != nil {
        http.Error(w, `{"success": false, "error": "Invalid JSON"}`, http.StatusBadRequest)
        return
    }

	if enableKey {
		if validKey == "your_secret_key" {
			http.Error(w, `{"success": false, "error": "Please set a valid key"}`, http.StatusForbidden)
			return
		}
		if requestData.Key != validKey {
			http.Error(w, `{"success": false, "error": "Unauthorized key"}`, http.StatusForbidden)
			return
		}
	}

	if enableIps {
		ip := getClientIP(r)
		if !contains(allowedIps, ip) {
			http.Error(w, `{"success": false, "error": "Unauthorized IP"}`, http.StatusForbidden)
			return
		}
	}

	if requestData.URL == "" {
		http.Error(w, `{"success": false, "error": "URL not provided"}`, http.StatusBadRequest)
		return
	}

	// Log the URL to be proxied
	log.Printf("Proxying URL: %s", requestData.URL)

	resp, err := http.Get(requestData.URL)
	if err != nil || resp.StatusCode >= 400 {
		http.Error(w, `{"success": false, "error": "Failed to fetch resource"}`, http.StatusBadGateway)
		return
	}

	// Set CORS headers
	for k, v := range resp.Header {
		for _, val := range v {
			w.Header().Add(k, val)
		}
	}
	w.Header().Set("Access-Control-Allow-Origin", "*")

	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
	defer resp.Body.Close()
}

func getClientIP(r *http.Request) string {
	ip := r.Header.Get("Cf-Connecting-Ip")
	if ip == "" {
		ip = r.RemoteAddr
	}
	if colon := strings.LastIndex(ip, ":"); colon != -1 {
		ip = ip[:colon]
	}
	return ip
}

func contains(list []string, item string) bool {
	for _, v := range list {
		if v == item {
			return true
		}
	}
	return false
}
