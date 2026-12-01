// SPDX-FileCopyrightText: © 2026 Nfrastack <code@nfrastack.com>
//
// SPDX-License-Identifier: AGPL-3.0-or-later

package docker

import (
	"context"
	"fmt"
	"github.com/nfrastack/herald/internal/log"
	"strings"
	"sync"
	"time"

	"github.com/docker/docker/api/types/events"
	dfilters "github.com/docker/docker/api/types/filters"
	"github.com/docker/docker/client"
)

type SharedConnection struct {
	client      *client.Client
	apiURL      string
	subscribers map[string]*DockerProvider // providers sharing this connection
	eventChan   chan events.Message
	running     bool
	ctx         context.Context
	cancel      context.CancelFunc
	mutex       sync.RWMutex
	logPrefix   string
	lastEventMu sync.RWMutex
	lastEventAt time.Time
}

type ConnectionManager struct {
	connections map[string]*SharedConnection // keyed by API URL + auth hash
	mutex       sync.RWMutex
}

var (
	globalConnectionManager *ConnectionManager
	connectionManagerOnce   sync.Once
)

func GetConnectionManager() *ConnectionManager {
	connectionManagerOnce.Do(func() {
		globalConnectionManager = &ConnectionManager{
			connections: make(map[string]*SharedConnection),
		}
	})
	return globalConnectionManager
}

func (cm *ConnectionManager) getConnectionKey(apiURL, authUser, authPass string) string {
	return fmt.Sprintf("%s|%s|%s", apiURL, authUser, authPass)
}

func (cm *ConnectionManager) GetOrCreateConnection(provider *DockerProvider) (*SharedConnection, error) {
	connKey := cm.getConnectionKey(provider.config.APIURL, provider.config.APIAuthUser, provider.config.APIAuthPass)

	cm.mutex.Lock()
	defer cm.mutex.Unlock()

	if conn, exists := cm.connections[connKey]; exists {
		log.NewScopedLogger("[input/docker]", "").With("action", "provider.init", "component", "docker/connection-manager", "provider", provider.profileName).Debug("existing connection (key: %s)", connKey)

		conn.mutex.Lock()
		conn.subscribers[provider.profileName] = provider
		subscriberCount := len(conn.subscribers)
		conn.mutex.Unlock()

		log.NewScopedLogger("[input/docker]", "").With("action", "provider.init", "component", "docker/connection-manager", "provider", provider.profileName).Info("shared connection to %s (%d total subscribers)", provider.config.APIURL, subscriberCount)

		return conn, nil
	}

	log.NewScopedLogger("[input/docker]", "").With("action", "provider.init", "component", "docker/connection-manager", "provider", provider.profileName).Debug("new shared connection (key: %s)", connKey)

	ctx, cancel := context.WithCancel(context.Background())

	conn := &SharedConnection{
		client:      provider.client, // Use the provider's already-configured client
		apiURL:      provider.config.APIURL,
		subscribers: make(map[string]*DockerProvider),
		eventChan:   make(chan events.Message, 100), // Buffered channel for events
		ctx:         ctx,
		cancel:      cancel,
		logPrefix:   fmt.Sprintf("[docker/connection-manager/%s]", provider.config.APIURL),
	}

	conn.subscribers[provider.profileName] = provider

	cm.connections[connKey] = conn

	log.NewScopedLogger("[input/docker]", "").With("action", "provider.init", "component", "docker/connection-manager", "provider", provider.profileName).Info("shared connection to %s", provider.config.APIURL)

	return conn, nil
}

func (cm *ConnectionManager) RemoveProvider(provider *DockerProvider) {
	connKey := cm.getConnectionKey(provider.config.APIURL, provider.config.APIAuthUser, provider.config.APIAuthPass)

	cm.mutex.Lock()
	defer cm.mutex.Unlock()

	conn, exists := cm.connections[connKey]
	if !exists {
		return
	}

	conn.mutex.Lock()
	delete(conn.subscribers, provider.profileName)
	subscriberCount := len(conn.subscribers)
	conn.mutex.Unlock()

	log.NewScopedLogger("[input/docker]", "").With("action", "provider.shutdown", "component", "docker/connection-manager", "provider", provider.profileName).Debug("shared connection to %s (%d remaining subscribers)", provider.config.APIURL, subscriberCount)

	if subscriberCount == 0 {
		log.NewScopedLogger("[input/docker]", "").With("action", "provider.shutdown", "component", "docker/connection-manager").Debug("no more subscribers, cleaning up shared connection to %s", provider.config.APIURL)
		conn.Stop()
		delete(cm.connections, connKey)
	}
}

func shortID(id string) string {
	if len(id) > 12 {
		return id[:12]
	}
	return id
}

func (sc *SharedConnection) buildEventFilters() dfilters.Args {
	f := dfilters.NewArgs()
	f.Add("type", "container")
	f.Add("event", "create")
	f.Add("event", "start")
	f.Add("event", "restart")
	f.Add("event", "unpause")
	f.Add("event", "stop")
	f.Add("event", "pause")
	f.Add("event", "die")
	f.Add("event", "died")
	f.Add("event", "kill")
	f.Add("event", "destroy")

	needsSwarm := false
	sc.mutex.RLock()
	for _, provider := range sc.subscribers {
		if provider.swarmMode {
			needsSwarm = true
			break
		}
	}
	sc.mutex.RUnlock()

	if needsSwarm {
		f.Add("type", "service")
		f.Add("event", "create")
		f.Add("event", "update")
		f.Add("event", "remove")
		log.NewScopedLogger("[input/docker]", "").With("action", "sync.start").Debug("added service events to filter (swarm mode needed)")
	}

	return f
}

func (sc *SharedConnection) StartEventStreaming() error {
	if sc.running {
		return nil
	}

	sc.running = true
	sc.noteEvent()

	go sc.streamLoop()

	return nil
}

func (sc *SharedConnection) streamLoop() {
	backoff := time.Second
	const maxBackoff = 5 * time.Minute
	attempt := 0

	for {
		select {
		case <-sc.ctx.Done():
			log.NewScopedLogger("[input/docker]", "").With("action", "provider.shutdown").Debug("event streaming stopped (context cancelled)")
			return
		default:
		}

		attempt++
		eventChan, errChan := sc.client.Events(sc.ctx, events.ListOptions{
			Filters: sc.buildEventFilters(),
		})

		log.NewScopedLogger("[input/docker]", "").With("action", "sync.start").Info("shared event streaming started (attempt %d)", attempt)

		reconnect := true
		for reconnect {
			select {
			case <-sc.ctx.Done():
				log.NewScopedLogger("[input/docker]", "").With("action", "provider.shutdown").Debug("event streaming stopped (context cancelled)")
				return

			case err, ok := <-errChan:
				if !ok {
					errChan = nil
					continue
				}
				if err != nil {
					log.NewScopedLogger("[input/docker]", "").With("action", "provider.reconnect", "component", "docker/shared").Error("event stream error (attempt %d): %v", attempt, err)
					sc.mutex.RLock()
					for profileName := range sc.subscribers {
						log.NewScopedLogger("[input/docker]", "").With("action", "provider.reconnect", "component", "docker/shared").Error("stream error affects subscriber '%s', retry in %v", profileName, backoff)
					}
					sc.mutex.RUnlock()
				} else {
					log.NewScopedLogger("[input/docker]", "").With("action", "provider.reconnect", "component", "docker/shared").Error("event stream closed (attempt %d), retry in %v", attempt, backoff)
				}
				reconnect = false

			case event, ok := <-eventChan:
				if !ok {
					log.NewScopedLogger("[input/docker]", "").With("action", "provider.reconnect", "component", "docker/shared").Error("event channel closed (attempt %d), retry in %v", attempt, backoff)
					reconnect = false
					continue
				}
				backoff = time.Second
				sc.noteEvent()
				sc.distributeEvent(event)
			}
		}

		select {
		case <-sc.ctx.Done():
			log.NewScopedLogger("[input/docker]", "").With("action", "provider.shutdown").Debug("event streaming stopped (context cancelled)")
			return
		case <-time.After(backoff):
		}

		backoff *= 2
		if backoff > maxBackoff {
			backoff = maxBackoff
		}
	}
}

func (sc *SharedConnection) distributeEvent(event events.Message) {
	sc.mutex.RLock()
	subscribers := make([]*DockerProvider, 0, len(sc.subscribers))
	for _, provider := range sc.subscribers {
		subscribers = append(subscribers, provider)
	}
	sc.mutex.RUnlock()

	containerName := event.Actor.Attributes["name"]
	containerName = strings.TrimPrefix(containerName, "/")

	log.NewScopedLogger("[input/docker]", "").With("action", "provider.event", "component", "docker/shared", "container", containerName, "id", shortID(event.Actor.ID)).Verbose("event: '%s'", event.Action)

	for _, provider := range subscribers {
		go func(p *DockerProvider) {
			ctx := context.Background()
			if event.Type == "container" {
				p.handleContainerEventFiltered(ctx, event)
			} else if event.Type == "service" && p.swarmMode {
				p.handleServiceEventFiltered(ctx, event)
			}
		}(provider)
	}
}

func (sc *SharedConnection) Stop() {
	if !sc.running {
		return
	}

	log.NewScopedLogger("[input/docker]", "").With("action", "provider.shutdown").Debug("shared connection stopping")
	sc.running = false
	sc.cancel()
}

func (sc *SharedConnection) GetSubscriberCount() int {
	sc.mutex.RLock()
	defer sc.mutex.RUnlock()
	return len(sc.subscribers)
}

func (sc *SharedConnection) noteEvent() {
	sc.lastEventMu.Lock()
	defer sc.lastEventMu.Unlock()
	sc.lastEventAt = time.Now()
}

func (sc *SharedConnection) Silence() time.Duration {
	sc.lastEventMu.RLock()
	defer sc.lastEventMu.RUnlock()
	if sc.lastEventAt.IsZero() {
		return 0
	}
	return time.Since(sc.lastEventAt)
}
