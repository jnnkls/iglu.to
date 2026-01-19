package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	log "github.com/sirupsen/logrus"
	"github.com/urfave/cli/v3"
)

const pingPeriod = 30 * time.Second

type TunnelResponse struct {
	Subdomain string `json:"subdomain"`
	Token     string `json:"token"`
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

var (
	wsMu      sync.Mutex
	streams   = make(map[string]chan []byte)
	streamsMu sync.Mutex
)

func main() {
	log.SetFormatter(&log.TextFormatter{
		FullTimestamp: true,
	})

	cmd := &cli.Command{
		Name:  "to",
		Usage: "Establish a tunnel to the world",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:  "wormhole",
				Usage: "Defines the control server base URL",
				Value: "https://iglu.to",
			},
			&cli.StringFlag{
				Name:     "port",
				Aliases:  []string{"p"},
				Usage:    "Defines the local port you want to open to the world",
				Required: true,
			},
		},
		Action: func(ctx context.Context, c *cli.Command) error {
			server := c.String("wormhole")
			local := c.String("port")
			runClient(server, local)
			return nil
		},
	}

	if err := cmd.Run(context.Background(), os.Args); err != nil {
		log.WithError(err).Fatal("Application failed")
	}
}

func runClient(server, localAddr string) {
	log.Info("Requesting new tunnel")

	tr, err := requestNewTunnel(server)
	if err != nil {
		log.WithError(err).Fatal("Failed to request new tunnel")
	}

	log.WithFields(log.Fields{
		"url":       fmt.Sprintf("https://%s.iglu.to", tr.Subdomain),
		"subdomain": tr.Subdomain,
	}).Info("Tunnel created")

	ws, err := connectControl(server, tr.Token)
	if err != nil {
		log.WithError(err).Fatal("Failed to connect to tunnel control")
	}

	handleTunnel(ws, localAddr)

	log.Info("Tunnel connection closed")
}

func requestNewTunnel(server string) (TunnelResponse, error) {
	var tr TunnelResponse
	resp, err := http.Post(fmt.Sprintf("%s/newtunnel", server), "application/json", nil)
	if err != nil {
		return tr, fmt.Errorf("http request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return tr, fmt.Errorf("server returned non-200 status: %s", resp.Status)
	}

	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return tr, fmt.Errorf("failed to decode response: %w", err)
	}

	return tr, nil
}

func extractHost(input string) (string, error) {
	u, err := url.Parse(input)
	if err != nil {
		return "", err
	}

	if u.Host == "" {
		u, err = url.Parse("scheme://" + input)
		if err != nil {
			return "", err
		}
	}

	return u.Hostname(), nil
}

func connectControl(server, token string) (*websocket.Conn, error) {
	host, err := extractHost(server)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}

	u := url.URL{
		Scheme: "wss",
		Host:   host,
		Path:   "/wormhole",
	}

	ws, _, err := websocket.DefaultDialer.Dial(u.String(), http.Header{
		"Authorization": {"Bearer " + token},
	})
	if err != nil {
		return nil, fmt.Errorf("websocket dial failed: %w", err)
	}

	ws.SetReadDeadline(time.Now().Add(pingPeriod * 2))
	ws.SetPongHandler(func(string) error {
		ws.SetReadDeadline(time.Now().Add(pingPeriod * 2))
		return nil
	})

	go func() {
		ticker := time.NewTicker(pingPeriod)
		defer ticker.Stop()
		for range ticker.C {
			wsMu.Lock()
			err := ws.WriteControl(websocket.PingMessage, []byte{}, time.Now().Add(10*time.Second))
			wsMu.Unlock()
			if err != nil {
				return
			}
		}
	}()

	return ws, nil
}

func handleTunnel(ws *websocket.Conn, localAddr string) {
	defer ws.Close()
	for {
		_, data, err := ws.ReadMessage()
		if err != nil {
			if websocket.IsCloseError(err, websocket.CloseNormalClosure, websocket.CloseGoingAway) {
				log.Debug("WebSocket closed normally")
			} else {
				log.WithError(err).Error("WebSocket read error")
			}
			return
		}

		mType, id, payload, err := decodeMessage(data)
		if err != nil {
			log.WithError(err).Error("Failed to decode message from server")
			continue
		}

		switch mType {
		case typeConnect:
			log.WithField("streamID", id).Info("Starting new local connection")
			ch := make(chan []byte, 1000)
			streamsMu.Lock()
			if old, exists := streams[id]; exists {
				log.WithField("streamID", id).Warn("Stream already exists, closing old one")
				close(old)
			}
			streams[id] = ch
			streamsMu.Unlock()
			go handleLocalConnection(ws, localAddr, id, ch)

		case typeData:
			streamsMu.Lock()
			ch, ok := streams[id]
			streamsMu.Unlock()
			if ok {
				select {
				case ch <- payload:
				case <-time.After(5 * time.Second):
					log.WithField("streamID", id).Warn("Timeout sending data to stream channel")
				}
			} else {
				log.WithField("streamID", id).Warn("Received data for unknown stream")
			}

		case typeClose:
			log.WithField("streamID", id).Debug("Received close signal from server")
			streamsMu.Lock()
			if ch, ok := streams[id]; ok {
				close(ch)
				delete(streams, id)
			}
			streamsMu.Unlock()
		}
	}
}

func handleLocalConnection(ws *websocket.Conn, localAddr, id string, ch chan []byte) {
	localConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%s", localAddr))
	if err != nil {
		log.WithError(err).WithField("port", localAddr).Error("Failed to connect to local port")
		wsMu.Lock()
		closeMsg := encodeMessage(typeClose, id, nil)
		ws.WriteMessage(websocket.BinaryMessage, closeMsg)
		wsMu.Unlock()
		return
	}
	defer localConn.Close()

	defer func() {
		streamsMu.Lock()
		if streams[id] == ch {
			delete(streams, id)
		}
		streamsMu.Unlock()
	}()

	// TCP -> WS
	go func() {
		defer func() {
			wsMu.Lock()
			closeMsg := encodeMessage(typeClose, id, nil)
			ws.WriteMessage(websocket.BinaryMessage, closeMsg)
			wsMu.Unlock()
			log.WithField("streamID", id).Debug("Local connection (TCP->WS) closed")
		}()

		buf := make([]byte, 32*1024)
		for {
			n, err := localConn.Read(buf)
			if n > 0 {
				dataMsg := encodeMessage(typeData, id, buf[:n])
				wsMu.Lock()
				werr := ws.WriteMessage(websocket.BinaryMessage, dataMsg)
				wsMu.Unlock()
				if werr != nil {
					log.WithError(werr).WithField("streamID", id).Error("Error writing to WebSocket")
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					log.WithError(err).WithField("streamID", id).Error("Local read error")
				}
				return
			}
		}
	}()

	// WS -> TCP
	for data := range ch {
		if len(data) == 0 {
			if tcpConn, ok := localConn.(*net.TCPConn); ok {
				log.WithField("streamID", id).Debug("Received EOF, closing write for local TCP")
				tcpConn.CloseWrite()
			}
			continue
		}
		_, err := localConn.Write(data)
		if err != nil {
			log.WithError(err).WithField("streamID", id).Error("Error writing to local connection")
			return
		}
	}
	log.WithField("streamID", id).Debug("Local connection (WS->TCP) loop finished")
}
