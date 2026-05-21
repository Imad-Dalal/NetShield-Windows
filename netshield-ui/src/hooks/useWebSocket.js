import { useEffect, useRef, useState, useCallback } from 'react';
import { Client } from '@stomp/stompjs';
import SockJS from 'sockjs-client';

export function useWebSocket() {
  const [liveAlerts, setLiveAlerts] = useState([]);
  const [liveTraffic, setLiveTraffic] = useState([]);
  const [connected, setConnected] = useState(false);
  const clientRef = useRef(null);
  const trafficUpdateRef = useRef(null);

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
          const msg = JSON.parse(message.body);
          const newAlert = {
            id:          msg.id          || Date.now(),
            alertType:   msg.alertType   || msg.alert_type  || 'UNKNOWN',
            severity:    msg.severity    || 'LOW',
            srcIp:       msg.srcIp       || msg.src_ip      || 'unknown',
            dstIp:       msg.dstIp       || msg.dst_ip      || '',
            description: msg.description || '',
            packetCount: msg.packetCount || msg.packet_count || 0,
            timestamp:   msg.timestamp   || msg.timestamp    || new Date().toISOString()
          };
          setLiveAlerts((prev) => {
            if (prev.find((a) => a.id === newAlert.id)) return prev;
            return [newAlert, ...prev].slice(0, 500);
          });
        } catch (e) {
          // ignore
        }
      });

      client.subscribe('/topic/traffic', (message) => {
        try {
          const data = JSON.parse(message.body);
          if (trafficUpdateRef.current) {
            clearTimeout(trafficUpdateRef.current);
          }
          trafficUpdateRef.current = setTimeout(() => {
            setLiveTraffic((prev) => {
              const next = [...prev, data];
              return next.slice(-60);
            });
          }, 200);
        } catch (e) {
          // ignore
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
    if (trafficUpdateRef.current) {
      clearTimeout(trafficUpdateRef.current);
    }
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
