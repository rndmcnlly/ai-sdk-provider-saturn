/**
 * AI SDK Provider for Saturn - Zero-Configuration AI Service Discovery
 *
 * This provider discovers Saturn services on the local network via mDNS/DNS-SD
 * and routes AI SDK requests to discovered endpoints with automatic failover.
 */

import {
  JSONValue,
  LanguageModelV2,
  LanguageModelV2CallOptions,
  LanguageModelV2CallWarning,
  LanguageModelV2Content,
  LanguageModelV2FinishReason,
  LanguageModelV2Prompt,
  LanguageModelV2StreamPart,
  LanguageModelV2Usage,
  NoSuchModelError,
  ProviderV2,
  SharedV2ProviderMetadata,
} from '@ai-sdk/provider';
import { generateId } from '@ai-sdk/provider-utils';
import multicastDns from 'multicast-dns';

// ============================================================================
// Types
// ============================================================================

/** A discovered Saturn service on the network */
export interface DiscoveredService {
  /** Service instance name (e.g., "Eliza") */
  name: string;
  /** Resolved hostname or IP address */
  host: string;
  /** Port number */
  port: number;
  /** Full endpoint URL (e.g., "http://192.168.1.100:8080/v1") */
  endpoint: string;
  /** Priority for service selection (lower = preferred) */
  priority: number;
  /** Ephemeral API key from TXT record */
  ephemeralKey: string;
  /** Authentication type */
  authType: 'none' | 'psk' | 'bearer';
  /** Service capabilities */
  capabilities: string[];
  /** Cost tier */
  cost: 'free' | 'paid' | 'unknown';
  /** Available models (fetched via HTTP) */
  models: string[];
  /** Timestamp when models were last fetched */
  modelsLastFetched: number | null;
}

/** Partial service info during discovery (before all records received) */
interface PartialService {
  name: string;
  host?: string;
  port?: number;
  priority?: number;
  ephemeralKey?: string;
  authType?: 'none' | 'psk' | 'bearer';
  capabilities?: string[];
  cost?: 'free' | 'paid' | 'unknown';
  lastSeen: number;
}

/** OpenAI-compatible message format */
interface OpenAIMessage {
  role: 'system' | 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_calls?: Array<{
    id: string;
    type: 'function';
    function: { name: string; arguments: string };
  }>;
  tool_call_id?: string;
}

/** OpenAI-compatible chat completion response */
interface OpenAIChatResponse {
  id: string;
  object: 'chat.completion';
  created: number;
  model: string;
  choices: Array<{
    index: number;
    message: {
      role: 'assistant';
      content: string | null;
      tool_calls?: Array<{
        id: string;
        type: 'function';
        function: { name: string; arguments: string };
      }>;
    };
    finish_reason: string;
  }>;
  usage: {
    prompt_tokens: number;
    completion_tokens: number;
    total_tokens: number;
  };
}

/** OpenAI-compatible models list response */
interface OpenAIModelsResponse {
  object: 'list';
  data: Array<{
    id: string;
    object: 'model';
    owned_by: string;
  }>;
}

// ============================================================================
// Saturn Discovery
// ============================================================================

const SATURN_SERVICE_TYPE = '_saturn._tcp.local';
const SERVICE_TIMEOUT_MS = 60000; // Remove services not seen for 60s

/**
 * Background mDNS discovery for Saturn services.
 * Maintains a live registry of available services and their ephemeral keys.
 */
export class SaturnDiscovery {
  private mdns: ReturnType<typeof multicastDns> | null = null;
  private services: Map<string, DiscoveredService> = new Map();
  private partialServices: Map<string, PartialService> = new Map();
  private cleanupInterval: NodeJS.Timeout | null = null;
  private queryInterval: NodeJS.Timeout | null = null;
  private started = false;

  constructor() {}

  /** Start background discovery */
  start(): void {
    if (this.started) return;
    this.started = true;

    this.mdns = multicastDns();

    this.mdns.on('response', (response) => {
      this.handleResponse(response);
    });

    // Initial query
    this.sendQuery();

    // Periodic re-query to catch new services and refresh TXT records
    this.queryInterval = setInterval(() => {
      this.sendQuery();
    }, 10000); // Every 10 seconds

    // Cleanup stale services
    this.cleanupInterval = setInterval(() => {
      this.cleanupStaleServices();
    }, 15000);
  }

  /** Stop discovery and cleanup */
  stop(): void {
    if (!this.started) return;
    this.started = false;

    if (this.queryInterval) {
      clearInterval(this.queryInterval);
      this.queryInterval = null;
    }
    if (this.cleanupInterval) {
      clearInterval(this.cleanupInterval);
      this.cleanupInterval = null;
    }
    if (this.mdns) {
      this.mdns.destroy();
      this.mdns = null;
    }
    this.services.clear();
    this.partialServices.clear();
  }

  /** Send mDNS query for Saturn services */
  private sendQuery(): void {
    if (!this.mdns) return;

    this.mdns.query({
      questions: [
        { name: SATURN_SERVICE_TYPE, type: 'PTR' },
      ],
    });
  }

  /** Handle mDNS response packets */
  private handleResponse(response: multicastDns.ResponsePacket): void {
    const now = Date.now();

    for (const answer of [...response.answers, ...response.additionals]) {
      if (answer.type === 'PTR' && answer.name === SATURN_SERVICE_TYPE) {
        // PTR record points to service instance name
        const instanceName = answer.data as string;
        const serviceName = instanceName.replace(`.${SATURN_SERVICE_TYPE}`, '');

        if (!this.partialServices.has(serviceName)) {
          this.partialServices.set(serviceName, {
            name: serviceName,
            lastSeen: now,
          });
        }

        // Query for SRV and TXT records
        this.mdns?.query({
          questions: [
            { name: instanceName, type: 'SRV' },
            { name: instanceName, type: 'TXT' },
          ],
        });
      }

      if (answer.type === 'SRV') {
        const instanceName = answer.name;
        const serviceName = instanceName.replace(`.${SATURN_SERVICE_TYPE}`, '');
        const srvData = answer.data as { target: string; port: number };

        const partial = this.partialServices.get(serviceName);
        if (partial) {
          partial.host = srvData.target.replace(/\.$/, '');
          partial.port = srvData.port;
          partial.lastSeen = now;
          this.tryPromoteService(serviceName);
        }
      }

      if (answer.type === 'TXT') {
        const instanceName = answer.name;
        const serviceName = instanceName.replace(`.${SATURN_SERVICE_TYPE}`, '');
        const txtData = answer.data as Buffer[];

        const partial = this.partialServices.get(serviceName);
        if (partial) {
          partial.lastSeen = now;
          this.parseTxtRecords(partial, txtData);
          this.tryPromoteService(serviceName);
        }

        // Also update existing service's ephemeral key if it changed
        const existing = this.services.get(serviceName);
        if (existing) {
          const tempPartial: PartialService = { name: serviceName, lastSeen: now };
          this.parseTxtRecords(tempPartial, txtData);
          if (tempPartial.ephemeralKey && tempPartial.ephemeralKey !== existing.ephemeralKey) {
            existing.ephemeralKey = tempPartial.ephemeralKey;
          }
        }
      }

      // Handle A/AAAA records for hostname resolution
      if (answer.type === 'A' || answer.type === 'AAAA') {
        const hostname = answer.name.replace(/\.$/, '');
        const ip = answer.data as string;

        // Update any partial services waiting for this hostname
        for (const [name, partial] of this.partialServices) {
          if (partial.host === hostname) {
            partial.host = ip;
            this.tryPromoteService(name);
          }
        }

        // Update existing services
        for (const [, service] of this.services) {
          if (service.host === hostname) {
            service.host = ip;
            service.endpoint = `http://${ip}:${service.port}/v1`;
          }
        }
      }
    }
  }

  /** Parse TXT record key=value pairs */
  private parseTxtRecords(partial: PartialService, txtData: Buffer[]): void {
    for (const buf of txtData) {
      const str = buf.toString('utf-8');
      const eqIdx = str.indexOf('=');
      if (eqIdx === -1) continue;

      const key = str.slice(0, eqIdx).toLowerCase();
      const value = str.slice(eqIdx + 1);

      switch (key) {
        case 'priority':
          partial.priority = parseInt(value, 10) || 50;
          break;
        case 'ephemeral_key':
          partial.ephemeralKey = value;
          break;
        case 'auth':
          partial.authType = value as 'none' | 'psk' | 'bearer';
          break;
        case 'capabilities':
          partial.capabilities = value.split(',').map((s) => s.trim());
          break;
        case 'cost':
          partial.cost = value as 'free' | 'paid' | 'unknown';
          break;
      }
    }
  }

  /** Promote a partial service to a full service when we have enough info */
  private tryPromoteService(serviceName: string): void {
    const partial = this.partialServices.get(serviceName);
    if (!partial || !partial.host || !partial.port) return;

    // Check if service already exists - if so, just update it
    const existing = this.services.get(serviceName);
    if (existing) {
      // Update existing service
      existing.host = partial.host;
      existing.port = partial.port;
      existing.endpoint = `http://${partial.host}:${partial.port}/v1`;
      existing.priority = partial.priority ?? existing.priority;
      existing.ephemeralKey = partial.ephemeralKey ?? existing.ephemeralKey;
      existing.authType = partial.authType ?? existing.authType;
      existing.capabilities = partial.capabilities ?? existing.capabilities;
      existing.cost = partial.cost ?? existing.cost;
      return;
    }

    // Create new service
    const service: DiscoveredService = {
      name: partial.name,
      host: partial.host,
      port: partial.port,
      endpoint: `http://${partial.host}:${partial.port}/v1`,
      priority: partial.priority ?? 50,
      ephemeralKey: partial.ephemeralKey ?? '',
      authType: partial.authType ?? 'none',
      capabilities: partial.capabilities ?? [],
      cost: partial.cost ?? 'unknown',
      models: [],
      modelsLastFetched: null,
    };

    this.services.set(serviceName, service);
  }

  /** Remove services that haven't been seen recently */
  private cleanupStaleServices(): void {
    const now = Date.now();

    for (const [name, partial] of this.partialServices) {
      if (now - partial.lastSeen > SERVICE_TIMEOUT_MS) {
        this.partialServices.delete(name);
        this.services.delete(name);
      }
    }
  }

  /** Fetch models from a service's /v1/models endpoint */
  private async fetchModelsForService(service: DiscoveredService): Promise<void> {
    try {
      const headers: Record<string, string> = {
        'Content-Type': 'application/json',
      };

      if (service.authType !== 'none' && service.ephemeralKey) {
        headers['Authorization'] = `Bearer ${service.ephemeralKey}`;
      }

      const response = await fetch(`${service.endpoint}/models`, {
        method: 'GET',
        headers,
      });

      if (!response.ok) {
        return;
      }

      const data = (await response.json()) as OpenAIModelsResponse;
      service.models = data.data.map((m) => m.id);
      service.modelsLastFetched = Date.now();
    } catch (error) {
      console.warn(`[Saturn] Error fetching models from ${service.name}:`, error);
    }
  }

  /** Get all discovered services */
  getAllServices(): DiscoveredService[] {
    return Array.from(this.services.values());
  }

  /**
   * Get all endpoints that have a specific model, sorted by priority.
   * Fetches models on-demand if not yet fetched.
   */
  async getEndpointsForModel(modelId: string): Promise<DiscoveredService[]> {
    // Fetch models for services that haven't been queried yet
    const fetchPromises: Promise<void>[] = [];
    for (const service of this.services.values()) {
      if (service.modelsLastFetched === null) {
        fetchPromises.push(this.fetchModelsForService(service));
      }
    }
    await Promise.all(fetchPromises);

    // Filter services that have this model
    const matching = Array.from(this.services.values()).filter((s) =>
      s.models.includes(modelId)
    );

    // Sort by priority (lower first)
    matching.sort((a, b) => a.priority - b.priority);

    return matching;
  }

  /** Check if any services have been discovered */
  hasServices(): boolean {
    return this.services.size > 0;
  }
}

// ============================================================================
// Language Model Implementation
// ============================================================================

/** doGenerate return type matching LanguageModelV2 */
interface DoGenerateResult {
  content: Array<LanguageModelV2Content>;
  finishReason: LanguageModelV2FinishReason;
  usage: LanguageModelV2Usage;
  providerMetadata?: SharedV2ProviderMetadata;
  request?: { body?: unknown };
  response?: {
    id?: string;
    timestamp?: Date;
    modelId?: string;
    headers?: Record<string, string>;
    body?: unknown;
  };
  warnings: Array<LanguageModelV2CallWarning>;
}

/** doStream return type matching LanguageModelV2 */
interface DoStreamResult {
  stream: ReadableStream<LanguageModelV2StreamPart>;
  request?: { body?: unknown };
  response?: { headers?: Record<string, string> };
}

/**
 * Saturn language model that routes requests to discovered services.
 * Implements priority-based failover across services with the same model.
 */
export class SaturnChatLanguageModel implements LanguageModelV2 {
  readonly specificationVersion = 'v2' as const;
  readonly provider = 'saturn';
  readonly modelId: string;

  private discovery: SaturnDiscovery;

  constructor(modelId: string, discovery: SaturnDiscovery) {
    this.modelId = modelId;
    this.discovery = discovery;
  }

  /** No special URL handling */
  get supportedUrls(): Record<string, RegExp[]> {
    return {};
  }

  /** Convert AI SDK prompt format to OpenAI messages */
  private convertPrompt(prompt: LanguageModelV2Prompt): OpenAIMessage[] {
    const messages: OpenAIMessage[] = [];

    for (const message of prompt) {
      switch (message.role) {
        case 'system':
          messages.push({
            role: 'system',
            content: message.content,
          });
          break;

        case 'user':
          // Extract text from content parts
          const userTextParts: string[] = [];
          for (const part of message.content) {
            if (part.type === 'text') {
              userTextParts.push(part.text);
            }
          }
          messages.push({
            role: 'user',
            content: userTextParts.join('\n'),
          });
          break;

        case 'assistant':
          const assistantTextParts: string[] = [];
          const toolCalls: Array<{
            id: string;
            type: 'function';
            function: { name: string; arguments: string };
          }> = [];

          for (const part of message.content) {
            if (part.type === 'text') {
              assistantTextParts.push(part.text);
            } else if (part.type === 'tool-call') {
              toolCalls.push({
                id: part.toolCallId,
                type: 'function',
                function: {
                  name: part.toolName,
                  arguments: typeof part.input === 'string' ? part.input : JSON.stringify(part.input),
                },
              });
            }
          }

          messages.push({
            role: 'assistant',
            content: assistantTextParts.length > 0 ? assistantTextParts.join('\n') : null,
            ...(toolCalls.length > 0 ? { tool_calls: toolCalls } : {}),
          });
          break;

        case 'tool':
          for (const part of message.content) {
            if (part.type === 'tool-result') {
              let resultContent: string;
              const output = part.output;
              if (output && typeof output === 'object' && 'text' in output) {
                resultContent = String((output as { text: unknown }).text);
              } else if (typeof output === 'string') {
                resultContent = output;
              } else {
                resultContent = JSON.stringify(output);
              }
              messages.push({
                role: 'tool',
                tool_call_id: part.toolCallId,
                content: resultContent,
              });
            }
          }
          break;
      }
    }

    return messages;
  }

  /** Map OpenAI finish reason to AI SDK format */
  private mapFinishReason(reason: string | null): LanguageModelV2FinishReason {
    switch (reason) {
      case 'stop':
        return 'stop';
      case 'length':
        return 'length';
      case 'tool_calls':
        return 'tool-calls';
      case 'content_filter':
        return 'content-filter';
      default:
        return 'other';
    }
  }

  /** Try calling an endpoint, returns response or throws */
  private async callEndpoint(
    service: DiscoveredService,
    body: Record<string, unknown>,
    abortSignal?: AbortSignal
  ): Promise<Response> {
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
    };

    if (service.authType !== 'none' && service.ephemeralKey) {
      headers['Authorization'] = `Bearer ${service.ephemeralKey}`;
    }

    const response = await fetch(`${service.endpoint}/chat/completions`, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      signal: abortSignal,
    });

    if (!response.ok) {
      const errorBody = await response.text();
      throw new Error(`HTTP ${response.status}: ${errorBody}`);
    }

    return response;
  }

  /** Non-streaming generation */
  async doGenerate(options: LanguageModelV2CallOptions): Promise<DoGenerateResult> {
    const endpoints = await this.discovery.getEndpointsForModel(this.modelId);

    if (endpoints.length === 0) {
      throw new NoSuchModelError({
        modelId: this.modelId,
        modelType: 'languageModel',
        message: `Model '${this.modelId}' not found on any discovered Saturn service`,
      });
    }

    const messages = this.convertPrompt(options.prompt);
    const body: Record<string, unknown> = {
      model: this.modelId,
      messages,
      stream: false,
    };

    if (options.maxOutputTokens) body.max_tokens = options.maxOutputTokens;
    if (options.temperature !== undefined) body.temperature = options.temperature;
    if (options.topP !== undefined) body.top_p = options.topP;
    if (options.stopSequences) body.stop = options.stopSequences;

    // Try endpoints in priority order
    const errors: Error[] = [];
    for (const service of endpoints) {
      try {
        const response = await this.callEndpoint(service, body, options.abortSignal);
        const data = (await response.json()) as OpenAIChatResponse;

        const choice = data.choices[0];
        const content: LanguageModelV2Content[] = [];

        if (choice.message.content) {
          content.push({ type: 'text', text: choice.message.content });
        }

        if (choice.message.tool_calls) {
          for (const tc of choice.message.tool_calls) {
            content.push({
              type: 'tool-call',
              toolCallId: tc.id,
              toolName: tc.function.name,
              input: tc.function.arguments,
            });
          }
        }

        return {
          content,
          finishReason: this.mapFinishReason(choice.finish_reason),
          usage: {
            inputTokens: data.usage.prompt_tokens,
            outputTokens: data.usage.completion_tokens,
            totalTokens: data.usage.total_tokens,
          },
          request: { body },
          response: {
            id: data.id,
            timestamp: new Date(data.created * 1000),
            modelId: data.model,
            body: data as unknown as JSONValue,
          },
          warnings: [],
        };
      } catch (error) {
        errors.push(error as Error);
        // Continue to next endpoint
      }
    }

    throw new Error(
      `All Saturn endpoints failed for model '${this.modelId}':\n` +
        errors.map((e, i) => `  ${endpoints[i].name}: ${e.message}`).join('\n')
    );
  }

  /** Streaming generation */
  async doStream(options: LanguageModelV2CallOptions): Promise<DoStreamResult> {
    const endpoints = await this.discovery.getEndpointsForModel(this.modelId);

    if (endpoints.length === 0) {
      throw new NoSuchModelError({
        modelId: this.modelId,
        modelType: 'languageModel',
        message: `Model '${this.modelId}' not found on any discovered Saturn service`,
      });
    }

    const messages = this.convertPrompt(options.prompt);
    const body: Record<string, unknown> = {
      model: this.modelId,
      messages,
      stream: true,
    };

    if (options.maxOutputTokens) body.max_tokens = options.maxOutputTokens;
    if (options.temperature !== undefined) body.temperature = options.temperature;
    if (options.topP !== undefined) body.top_p = options.topP;
    if (options.stopSequences) body.stop = options.stopSequences;

    // Try endpoints in priority order
    const errors: Error[] = [];
    for (const service of endpoints) {
      try {
        const headers: Record<string, string> = {
          'Content-Type': 'application/json',
        };

        if (service.authType !== 'none' && service.ephemeralKey) {
          headers['Authorization'] = `Bearer ${service.ephemeralKey}`;
        }

        const response = await fetch(`${service.endpoint}/chat/completions`, {
          method: 'POST',
          headers,
          body: JSON.stringify(body),
          signal: options.abortSignal,
        });

        if (!response.ok) {
          const errorBody = await response.text();
          throw new Error(`HTTP ${response.status}: ${errorBody}`);
        }

        // Create transform stream to convert SSE to AI SDK stream parts
        const stream = this.createStreamTransformer(response);

        return {
          stream,
          request: { body },
          response: { headers: Object.fromEntries(response.headers.entries()) },
        };
      } catch (error) {
        errors.push(error as Error);
      }
    }

    throw new Error(
      `All Saturn endpoints failed for model '${this.modelId}':\n` +
        errors.map((e, i) => `  ${endpoints[i].name}: ${e.message}`).join('\n')
    );
  }

  /** Transform SSE stream to AI SDK stream parts */
  private createStreamTransformer(response: Response): ReadableStream<LanguageModelV2StreamPart> {
    const reader = response.body!.getReader();
    const decoder = new TextDecoder();

    let buffer = '';
    let isFirstChunk = true;
    let finishReason: LanguageModelV2FinishReason = 'other';
    let usage: LanguageModelV2Usage = { inputTokens: undefined, outputTokens: undefined, totalTokens: undefined };
    let currentTextId: string | null = null;
    const toolInputIds = new Map<number, string>(); // Map tool index to generated ID

    const self = this;

    return new ReadableStream({
      start(controller) {
        controller.enqueue({ type: 'stream-start', warnings: [] });
      },

      async pull(controller) {
        try {
          const { done, value } = await reader.read();

          if (done) {
            // Close any open text stream
            if (currentTextId) {
              controller.enqueue({ type: 'text-end', id: currentTextId });
            }
            controller.enqueue({ type: 'finish', finishReason, usage });
            controller.close();
            return;
          }

          buffer += decoder.decode(value, { stream: true });
          const lines = buffer.split('\n');
          buffer = lines.pop() || '';

          for (const line of lines) {
            if (!line.startsWith('data: ')) continue;

            const data = line.slice(6).trim();
            if (data === '[DONE]') continue;

            try {
              const parsed = JSON.parse(data);

              if (isFirstChunk && parsed.model) {
                controller.enqueue({
                  type: 'response-metadata',
                  id: parsed.id,
                  modelId: parsed.model,
                  timestamp: parsed.created ? new Date(parsed.created * 1000) : new Date(),
                });
                isFirstChunk = false;
              }

              const choice = parsed.choices?.[0];
              if (!choice) continue;

              const delta = choice.delta;

              // Handle text content
              if (delta?.content) {
                if (!currentTextId) {
                  currentTextId = generateId();
                  controller.enqueue({ type: 'text-start', id: currentTextId });
                }
                controller.enqueue({
                  type: 'text-delta',
                  id: currentTextId,
                  delta: delta.content,
                });
              }

              // Handle tool calls
              if (delta?.tool_calls) {
                for (const tc of delta.tool_calls) {
                  const index = tc.index ?? 0;
                  let toolId = toolInputIds.get(index);

                  if (tc.id) {
                    // New tool call starting
                    const newToolId: string = tc.id;
                    toolId = newToolId;
                    toolInputIds.set(index, newToolId);
                    controller.enqueue({
                      type: 'tool-input-start',
                      id: newToolId,
                      toolName: tc.function?.name || '',
                    });
                  }

                  if (toolId !== undefined && tc.function?.arguments) {
                    controller.enqueue({
                      type: 'tool-input-delta',
                      id: toolId,
                      delta: tc.function.arguments,
                    });
                  }
                }
              }

              // Handle finish reason
              if (choice.finish_reason) {
                finishReason = self.mapFinishReason(choice.finish_reason);

                // End any open tool inputs
                for (const [, toolId] of toolInputIds) {
                  controller.enqueue({ type: 'tool-input-end', id: toolId });
                }
              }

              // Handle usage
              if (parsed.usage) {
                usage = {
                  inputTokens: parsed.usage.prompt_tokens,
                  outputTokens: parsed.usage.completion_tokens,
                  totalTokens: parsed.usage.total_tokens,
                };
              }
            } catch {
              // Ignore parse errors for malformed chunks
            }
          }
        } catch (error) {
          controller.error(error);
        }
      },
    });
  }
}

// ============================================================================
// Provider Factory
// ============================================================================

/** Settings for the Saturn provider */
export interface SaturnProviderSettings {
  /**
   * Milliseconds to wait for initial service discovery.
   * Default: 3000
   */
  discoveryTimeout?: number;
}

/** Saturn provider interface */
export interface SaturnProvider extends ProviderV2 {
  (modelId: string): LanguageModelV2;

  /** Get the underlying discovery instance for advanced usage */
  getDiscovery(): SaturnDiscovery;

  /** Stop discovery and cleanup */
  destroy(): void;
}

/**
 * Create a Saturn provider instance.
 * Starts background mDNS discovery automatically.
 */
export function createSaturn(options: SaturnProviderSettings = {}): SaturnProvider {
  const discovery = new SaturnDiscovery();
  discovery.start();

  // Wait for initial discovery if timeout specified
  const discoveryTimeout = options.discoveryTimeout ?? 3000;
  let initialDiscoveryPromise: Promise<void> | null = null;

  const waitForDiscovery = async (): Promise<void> => {
    if (!initialDiscoveryPromise) {
      initialDiscoveryPromise = new Promise((resolve) => {
        const startTime = Date.now();
        const check = () => {
          if (discovery.hasServices() || Date.now() - startTime > discoveryTimeout) {
            resolve();
          } else {
            setTimeout(check, 100);
          }
        };
        check();
      });
    }
    return initialDiscoveryPromise;
  };

  const createLanguageModel = (modelId: string): LanguageModelV2 => {
    // Ensure discovery has started
    waitForDiscovery();
    return new SaturnChatLanguageModel(modelId, discovery);
  };

  const provider = function (modelId: string): LanguageModelV2 {
    if (new.target) {
      throw new Error('The Saturn provider function cannot be called with the new keyword.');
    }
    return createLanguageModel(modelId);
  } as SaturnProvider;

  provider.languageModel = createLanguageModel;

  provider.textEmbeddingModel = (modelId: string) => {
    throw new NoSuchModelError({ modelId, modelType: 'textEmbeddingModel' });
  };

  provider.imageModel = (modelId: string) => {
    throw new NoSuchModelError({ modelId, modelType: 'imageModel' });
  };

  provider.getDiscovery = () => discovery;
  provider.destroy = () => discovery.stop();

  return provider;
}

/** Default Saturn provider instance */
export const saturn = createSaturn();
