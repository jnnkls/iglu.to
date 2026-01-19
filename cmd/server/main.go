package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/dmitrymomot/saaskit/pkg/randomname"
	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
	"github.com/urfave/cli/v3"
)

var (
	upgrader = websocket.Upgrader{
		CheckOrigin: func(r *http.Request) bool { return true },
	}

	mu            sync.Mutex
	activeClients = make(map[string]*TunnelClient)
	tokenMap      = make(map[string]string)
	baseDomain    = "iglu.to"
)

type TunnelClient struct {
	Subdomain string
	Token     string
	Conn      *websocket.Conn
	mu        sync.Mutex
	streams   map[string]chan []byte
}

const (
	typeConnect = 1
	typeData    = 2
	typeClose   = 3
)

func encodeMessage(mType byte, id string, payload []byte) []byte {
	idBytes := []byte(id)
	res := make([]byte, 1+1+len(idBytes)+len(payload))
	res[0] = mType
	res[1] = byte(len(idBytes))
	copy(res[2:], idBytes)
	copy(res[2+len(idBytes):], payload)
	return res
}

func decodeMessage(data []byte) (byte, string, []byte, error) {
	if len(data) < 2 {
		return 0, "", nil, fmt.Errorf("message too short")
	}
	mType := data[0]
	idLen := int(data[1])
	if len(data) < 2+idLen {
		return 0, "", nil, fmt.Errorf("id length mismatch")
	}
	id := string(data[2 : 2+idLen])
	payload := data[2+idLen:]
	return mType, id, payload, nil
}

const pingPeriod = 30 * time.Second

func generateSubdomain() string {
	for {
		name := randomname.Simple()
		mu.Lock()
		_, exists := activeClients[name]
		mu.Unlock()
		if !exists {
			return name
		}
	}
}

func generateUniqueSubdomain() string {
	for {
		subdomain := generateSubdomain()
		mu.Lock()
		_, exists := activeClients[subdomain]
		mu.Unlock()
		if !exists {
			return subdomain
		}
	}
}

func generateToken() string {
	b := make([]byte, 16)
	_, err := rand.Read(b)
	if err != nil {
		log.WithError(err).Fatal("Failed to generate random token")
	}
	return hex.EncodeToString(b)
}

func handleNewTunnel(w http.ResponseWriter, r *http.Request) {
	if r.Host != baseDomain {
		log.WithField("host", r.Host).Warn("Forbidden access attempt to /newtunnel")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	subdomain := generateUniqueSubdomain()
	token := generateToken()

	mu.Lock()
	tokenMap[token] = subdomain
	mu.Unlock()

	resp := map[string]string{
		"subdomain": subdomain,
		"token":     token,
	}

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(resp); err != nil {
		log.WithError(err).Error("Failed to encode tunnel response")
	}
	log.WithFields(log.Fields{
		"subdomain": subdomain,
		"token":     token,
	}).Info("New tunnel requested")
}

func handleControl(w http.ResponseWriter, r *http.Request) {
	if r.Host != baseDomain {
		log.WithField("host", r.Host).Warn("Forbidden access attempt to /wormhole")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	authHeader := r.Header.Get("Authorization")
	if authHeader == "" || len(authHeader) < 8 {
		log.Warn("Missing or invalid Authorization header")
		http.Error(w, "Missing token", http.StatusUnauthorized)
		return
	}
	token := authHeader[7:]

	mu.Lock()
	subdomain, ok := tokenMap[token]
	mu.Unlock()
	if !ok {
		log.WithField("token", token).Warn("Invalid token provided")
		http.Error(w, "Invalid token", http.StatusForbidden)
		return
	}

	ws, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		log.WithError(err).Error("WebSocket upgrade failed")
		return
	}

	client := &TunnelClient{
		Subdomain: subdomain,
		Token:     token,
		Conn:      ws,
		streams:   make(map[string]chan []byte),
	}

	mu.Lock()
	if old, exists := activeClients[subdomain]; exists {
		log.WithField("subdomain", subdomain).Info("Closing existing tunnel for reconnection")
		old.Conn.Close()
	}
	activeClients[subdomain] = client
	mu.Unlock()

	log.WithField("subdomain", subdomain).Info("Tunnel control connection established")

	ws.SetReadDeadline(time.Now().Add(pingPeriod * 2))
	ws.SetPongHandler(func(string) error {
		ws.SetReadDeadline(time.Now().Add(pingPeriod * 2))
		return nil
	})

	done := make(chan struct{})

	go func() {
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				client.mu.Lock()
				err := ws.WriteControl(websocket.PingMessage, []byte{}, time.Now().Add(10*time.Second))
				client.mu.Unlock()
				if err != nil {
					log.WithError(err).WithField("subdomain", subdomain).Warn("Failed to send ping, closing connection")
					ws.Close()

					mu.Lock()
					if activeClients[subdomain] == client {
						delete(activeClients, subdomain)
					}
					mu.Unlock()

					return
				}
			}
		}
	}()

	go func() {
		defer func() {
			ws.Close()
			mu.Lock()
			if activeClients[subdomain] == client {
				delete(activeClients, subdomain)
			}
			mu.Unlock()
			close(done)
			log.WithField("subdomain", subdomain).Info("Tunnel control connection closed")
		}()

		for {
			_, data, err := ws.ReadMessage()
			if err != nil {
				if !websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
					log.WithError(err).WithField("subdomain", subdomain).Debug("Read error from tunnel control")
				}
				return
			}

			mType, id, payload, err := decodeMessage(data)
			if err != nil {
				log.WithError(err).WithField("subdomain", subdomain).Error("Failed to decode message from client")
				continue
			}

			client.mu.Lock()
			ch, ok := client.streams[id]
			client.mu.Unlock()

			if ok {
				if mType == typeData {
					select {
					case ch <- payload:
					case <-time.After(5 * time.Second):
						log.WithFields(log.Fields{
							"subdomain": subdomain,
							"streamID":  id,
						}).Warn("Timeout sending data to stream channel")
					}
				} else if mType == typeClose {
					log.WithFields(log.Fields{
						"subdomain": subdomain,
						"streamID":  id,
					}).Debug("Received close signal from client")
					close(ch)
					client.mu.Lock()
					delete(client.streams, id)
					client.mu.Unlock()
				}
			} else {
				if mType == typeData {
					log.WithFields(log.Fields{
						"subdomain": subdomain,
						"streamID":  id,
					}).Warn("Received data for unknown stream")
				}
			}
		}
	}()

	select {}
}

func handleProxy(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if !func() bool {
		return len(host) > len(baseDomain)+1 && host[len(host)-len(baseDomain)-1:] == "."+baseDomain
	}() {
		log.WithField("host", host).Warn("Invalid host for proxy")
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	subdomain := host[:len(host)-len(baseDomain)-1]

	mu.Lock()
	client, ok := activeClients[subdomain]
	mu.Unlock()
	if !ok {
		log.WithField("subdomain", subdomain).Warn("No active tunnel for subdomain")
		http.Error(w, "No tunnel for this subdomain", http.StatusNotFound)
		return
	}

	connID := fmt.Sprintf("%d", rand.Int63())
	log.WithFields(log.Fields{
		"subdomain": subdomain,
		"connID":    connID,
		"method":    r.Method,
		"path":      r.URL.Path,
	}).Info("Proxying request")

	ch := make(chan []byte, 1000)

	client.mu.Lock()
	client.streams[connID] = ch
	client.mu.Unlock()

	defer func() {
		log.WithField("connID", connID).Debug("Cleaning up proxy request resources")
		client.mu.Lock()
		if client.streams[connID] == ch {
			delete(client.streams, connID)
		}
		client.mu.Unlock()

		closeMsg := encodeMessage(typeClose, connID, nil)
		client.mu.Lock()
		if client.Conn != nil {
			err := client.Conn.WriteMessage(websocket.BinaryMessage, closeMsg)
			if err != nil {
				log.WithError(err).WithField("connID", connID).Error("Failed to send close signal to client")
			}
		}
		client.mu.Unlock()
	}()

	connectMsg := encodeMessage(typeConnect, connID, nil)
	client.mu.Lock()
	err := client.Conn.WriteMessage(websocket.BinaryMessage, connectMsg)
	client.mu.Unlock()
	if err != nil {
		log.WithError(err).WithField("connID", connID).Error("Failed to signal client for new connection")
		http.Error(w, "Failed to signal client", http.StatusInternalServerError)
		return
	}

	pr, pw := io.Pipe()

	go func() {
		defer pw.Close()
		if err := r.Write(pw); err != nil {
			log.WithError(err).WithField("connID", connID).Error("Error writing request to pipe")
		}
	}()

	go func() {
		defer pr.Close()
		buf := make([]byte, 32*1024)
		for {
			n, err := pr.Read(buf)
			if n > 0 {
				dataMsg := encodeMessage(typeData, connID, buf[:n])
				client.mu.Lock()
				werr := client.Conn.WriteMessage(websocket.BinaryMessage, dataMsg)
				client.mu.Unlock()
				if werr != nil {
					log.WithError(werr).WithField("connID", connID).Error("Error forwarding request data to client")
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					log.WithError(err).WithField("connID", connID).Error("Pipe read error")
				}

				dataMsg := encodeMessage(typeData, connID, nil)
				client.mu.Lock()
				client.Conn.WriteMessage(websocket.BinaryMessage, dataMsg)
				client.mu.Unlock()
				break
			}
		}
	}()

	hijacker, ok := w.(http.Hijacker)
	if !ok {
		log.WithField("connID", connID).Error("Hijacking not supported by ResponseWriter")
		http.Error(w, "Hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hijacker.Hijack()
	if err != nil {
		log.WithError(err).WithField("connID", connID).Error("Failed to hijack connection")
		http.Error(w, "Failed to hijack connection", http.StatusInternalServerError)
		return
	}
	defer conn.Close()

	timeout := time.NewTimer(30 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case data, ok := <-ch:
			if !ok {
				log.WithField("connID", connID).Debug("Response channel closed, finishing proxy loop")
				return
			}
			_, err := conn.Write(data)
			if err != nil {
				log.WithError(err).WithField("connID", connID).Error("Error writing to hijacked connection")
				return
			}
			if !timeout.Stop() {
				select {
				case <-timeout.C:
				default:
				}
			}
			timeout.Reset(30 * time.Second)
		case <-timeout.C:
			log.WithField("connID", connID).Warn("Proxy request timed out")
			return
		case <-r.Context().Done():
			log.WithField("connID", connID).Debug("Request context cancelled")
			return
		}
	}
}

func main() {
	log.SetFormatter(&log.TextFormatter{
		FullTimestamp: true,
	})

	cmd := &cli.Command{
		Name:  "iglu-server",
		Usage: "Establish a tunnel to the world",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:  "hostname",
				Usage: "Defines the control server hostname without protocol",
				Value: "iglu.to",
			},
			&cli.StringFlag{
				Name:    "port",
				Aliases: []string{"p"},
				Usage:   "Defines the server port",
				Value:   "8080",
			},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			baseDomain = c.String("hostname")
			port := c.String("port")

			http.HandleFunc("/newtunnel", handleNewTunnel)
			http.HandleFunc("/wormhole", handleControl)
			http.HandleFunc("/", handleProxy)

			log.WithFields(log.Fields{
				"hostname": baseDomain,
				"port":     port,
			}).Info("Server starting")
			return http.ListenAndServe(fmt.Sprintf(":%s", port), nil)
		},
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.WithError(err).Fatal("Application failed")
	}
}
