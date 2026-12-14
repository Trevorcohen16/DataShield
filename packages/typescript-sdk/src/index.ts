export type InspectionOptions = {
  minConfidence?: number;
  entityAllowlist?: string[];
};

export type Finding = {
  entity_type: string;
  start: number;
  end: number;
  confidence: number;
  action: string;
};

export type InspectionResult = {
  findings: Finding[];
  inspected_characters: number;
  warning: string;
};

export type AnonymizationResult = {
  protected_text: string;
  findings: Finding[];
  warning: string;
};

export type DataShieldOptions = {
  baseUrl: string;
  timeoutMs?: number;
  apiKey?: string;
  fetch?: typeof fetch;
};

export class DataShieldAPIError extends Error {
  constructor(
    message: string,
    public readonly status: number,
  ) {
    super(message);
    this.name = "DataShieldAPIError";
  }
}

export class DataShieldProtocolError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "DataShieldProtocolError";
  }
}

export class DataShield {
  private readonly baseUrl: string;
  private readonly timeoutMs: number;
  private readonly apiKey: string | undefined;
  private readonly fetchImpl: typeof fetch;

  constructor(options: DataShieldOptions) {
    if (!options.baseUrl.trim()) throw new TypeError("baseUrl is required");
    const normalized = options.baseUrl.replace(/\/+$/, "");
    this.baseUrl = normalized.endsWith("/api/v1")
      ? normalized
      : `${normalized}/api/v1`;
    this.timeoutMs = options.timeoutMs ?? 10_000;
    this.apiKey = options.apiKey;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0) {
      throw new TypeError("timeoutMs must be a positive number");
    }
    this.fetchImpl = options.fetch ?? fetch;
  }

  async inspect(text: string, options: InspectionOptions = {}): Promise<InspectionResult> {
    const result = await this.post("/inspect", text, options);
    if (!Array.isArray(result.findings) || typeof result.inspected_characters !== "number" ||
        typeof result.warning !== "string") {
      throw new DataShieldProtocolError("Unexpected inspect response shape");
    }
    return result as unknown as InspectionResult;
  }

  async anonymize(text: string, options: InspectionOptions = {}): Promise<AnonymizationResult> {
    const result = await this.post("/anonymize", text, options);
    if (typeof result.protected_text !== "string" || !Array.isArray(result.findings) ||
        typeof result.warning !== "string") {
      throw new DataShieldProtocolError("Unexpected anonymize response shape");
    }
    return result as unknown as AnonymizationResult;
  }

  private async post(
    path: string,
    text: string,
    options: InspectionOptions,
  ): Promise<Record<string, unknown>> {
    if (typeof text !== "string" || text.length === 0) {
      throw new TypeError("text must be a non-empty string");
    }
    const body: Record<string, unknown> = { text };
    if (options.minConfidence !== undefined) body.min_confidence = options.minConfidence;
    if (options.entityAllowlist !== undefined) body.entity_allowlist = options.entityAllowlist;

    const headers: Record<string, string> = {
      "content-type": "application/json",
      accept: "application/json",
    };
    if (this.apiKey) headers["X-API-Key"] = this.apiKey;

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
        method: "POST",
        headers,
        body: JSON.stringify(body),
        signal: controller.signal,
      });
      const payload: unknown = await response.json().catch(() => null);
      if (!response.ok) {
        throw new DataShieldAPIError(
          `DataShield API request failed with status ${response.status}`,
          response.status,
        );
      }
      if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
        throw new DataShieldProtocolError("API returned an invalid JSON object");
      }
      return payload as Record<string, unknown>;
    } finally {
      clearTimeout(timer);
    }
  }
}
