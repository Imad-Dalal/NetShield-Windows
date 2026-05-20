import { useEffect, useRef, useState, useCallback } from 'react';
import { Client } from '@stomp/stompjs';
import SockJS from 'sockjs-client';

export function useWebSocket() {
  const [liveAlerts, setLiveAlerts] = useState([]);
  const [liveTraffic, setLiveTraffic] = useState([]);
  const [connected, setConnected] = useState(false);
  const clientRef = useRef(null);

  const connect = useCallback(() => {
    const client = new Client({
      webSocketFactory: () => new SockJS('http://localhost:8080/ws'),
      reconnectDelay: 3000,
      heartbeatIncoming: 4000,
      heartbeatOutgoing: 4000,
      onConnect: () => {
        setConnected(true);
      },
      onDisconnect: () => {
        setConnected(false);
      },
      onStompError: () => {
        setConnected(false);
      },
    });

    client.onConnect = () => {
      setConnected(true);

      client.subscribe('/topic/alerts', (message) => {
        try {
          const alert = JSON.parse(message.body);
          setLiveAlerts((prev) => {
            if (prev.find((a) => a.id === alert.id)) return prev;
            return [alert, ...prev].slice(0, 500);
          });
        } catch (e) {
          // ignore parse errors
        }
      });

      client.subscribe('/topic/traffic', (message) => {
        try {
          const data = JSON.parse(message.body);
          setLiveTraffic((prev) => {
            const next = [...prev, data];
            return next.slice(-60);
          });
        } catch (e) {
          // ignore parse errors
        }
      });
    };

    client.onDisconnect = () => {
      setConnected(false);
    };

    client.activate();
    clientRef.current = client;
  }, []);

  const disconnect = useCallback(() => {
    if (clientRef.current) {
      clientRef.current.deactivate();
      clientRef.current = null;
    }
  }, []);

  useEffect(() => {
    connect();
    return () => disconnect();
  }, [connect, disconnect]);

  return { liveAlerts, liveTraffic, connected };
}
