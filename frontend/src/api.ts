import type { ApiErrorBody } from "./types";

export class ApiFailure extends Error {
  constructor(
    public status: number,
    public code: string,
    public requestId: string,
    message: string,
  ) {
    super(message);
  }
}

/** Calls the REST API. The key, when given, is sent only in the X-API-Key header and never stored in the URL. */
export async function apiFetch<T>(path: string, apiKey?: string | null, init: RequestInit = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  if (init.body) headers["Content-Type"] = "application/json";
  if (apiKey) headers["X-API-Key"] = apiKey;
  const extra = (init.headers as Record<string, string> | undefined) ?? {};
  const response = await fetch(path, { ...init, headers: { ...headers, ...extra } });
  const text = await response.text();
  const body = text ? (JSON.parse(text) as unknown) : null;
  if (!response.ok) {
    const envelope = (body ?? {}) as Partial<ApiErrorBody>;
    throw new ApiFailure(
      response.status,
      envelope.error?.code ?? "HTTP_ERROR",
      envelope.request_id ?? "",
      envelope.error?.message ?? `Request failed with ${response.status}`,
    );
  }
  return body as T;
}
