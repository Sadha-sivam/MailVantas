import { getBaseUrl } from './client';
import { AgentLifecycleEvent } from './types';

export interface SSEConnectionOptions {
  onEvent: (event: AgentLifecycleEvent) => void;
  onError?: (error: unknown) => void;
  onOpen?: () => void;
  onClose?: () => void;
}

export function subscribeInvestigationEvents(
  incidentId: string,
  options: SSEConnectionOptions
): () => void {
  const baseUrl = getBaseUrl();
  const token = process.env.NEXT_PUBLIC_MAILVANTAS_ACCESS_MODE === 'local'
    ? null
    : typeof window !== 'undefined'
      ? (localStorage.getItem('mailvantas_auth_token') || sessionStorage.getItem('mailvantas_auth_token'))
      : (process.env.NEXT_PUBLIC_AUTH_TOKEN || null);
  const url = `${baseUrl}/api/v1/investigations/${encodeURIComponent(incidentId)}/events`;

  let isClosed = false;
  const abortController = new AbortController();

  const handleEventData = (rawString: string, eventType: string) => {
    try {
      const parsed: unknown = JSON.parse(rawString);
      if (
        typeof parsed !== "object" ||
        parsed === null ||
        !("event_type" in parsed) ||
        typeof parsed.event_type !== "string" ||
        !("message" in parsed) ||
        typeof parsed.message !== "string" ||
        !("timestamp" in parsed) ||
        typeof parsed.timestamp !== "string"
      ) {
        throw new Error("SSE payload is missing required event fields.");
      }

      const event = {
        ...parsed,
        event_type: parsed.event_type || eventType,
      } as AgentLifecycleEvent;
      options.onEvent(event);
    } catch (error: unknown) {
      console.error("Failed to parse SSE payload:", error, rawString);
    }
  };

  const startStream = async () => {
    try {
      const headers: Record<string, string> = {
        'Accept': 'text/event-stream',
      };
      if (token) {
        headers['Authorization'] = `Bearer ${token}`;
      }

      const res = await fetch(url, {
        headers,
        signal: abortController.signal,
      });

      if (!res.ok) {
        throw new Error(`SSE stream connection failed with HTTP status ${res.status}`);
      }

      if (options.onOpen) {
        options.onOpen();
      }

      if (!res.body) {
        throw new Error('Response body not available for streaming');
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';
      // Kept across reads: an SSE event may arrive split over several network chunks.
      let currentEvent = 'message';
      let currentData = '';

      while (!isClosed) {
        const { done, value } = await reader.read();
        if (done) break;

        buffer += decoder.decode(value, { stream: true });
        const lines = buffer.split(/\r?\n/);
        buffer = lines.pop() || '';

        for (const line of lines) {
          if (line.startsWith('event:')) {
            currentEvent = line.slice(6).trim();
          } else if (line.startsWith('data:')) {
            currentData = line.slice(5).trim();
          } else if (line === '') {
            if (currentData) {
              handleEventData(currentData, currentEvent);
              if (currentEvent === 'agent.completed' || currentEvent === 'agent.failed') {
                if (options.onClose) options.onClose();
              }
              currentEvent = 'message';
              currentData = '';
            }
          }
        }
      }
    } catch (error: unknown) {
      if (
        isClosed ||
        (typeof error === "object" &&
          error !== null &&
          "name" in error &&
          error.name === "AbortError")
      ) return;
      if (options.onError) {
        options.onError(error);
      }
    } finally {
      if (!isClosed && options.onClose) {
        options.onClose();
      }
    }
  };

  startStream();

  // Cleanup unsubscriber
  return () => {
    isClosed = true;
    abortController.abort();
    if (options.onClose) {
      options.onClose();
    }
  };
}
