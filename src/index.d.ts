export type ProxyScheme = "http" | "https" | "socks4" | "socks5" | "socks5h";
export type GeoPreset = "dash" | "plus" | "underscore" | "hasproxy-residential" | "hasproxy-premium";

export declare const ALLOWED_SCHEMES: readonly ProxyScheme[];

export declare class ProxyParseError extends Error {}

export interface ProxyEndpointInit {
  scheme?: ProxyScheme | string;
  host: string;
  port: number;
  username?: string | null;
  password?: string | null;
}

export interface PlaywrightProxyConfig {
  server: string;
  username?: string;
  password?: string;
}

export interface PuppeteerProxyConfig {
  arg: string;
  server: string;
  authenticate?: { username: string; password: string };
}

export interface AxiosProxyConfig {
  protocol: string;
  host: string;
  port: number;
  auth?: { username: string; password: string };
}

export interface UndiciProxyConfig {
  uri: string;
  token?: string;
}

export declare class ProxyEndpoint {
  readonly scheme: ProxyScheme;
  readonly host: string;
  readonly port: number;
  readonly username: string | null;
  readonly password: string | null;
  readonly hasAuth: boolean;
  readonly hostPort: string;

  constructor(init: ProxyEndpointInit);
  serverUrl(): string;
  toUrl(opts?: { urlEncode?: boolean }): string;
  toMaskedUrl(): string;
  toPlaywright(): PlaywrightProxyConfig;
  toPuppeteer(): PuppeteerProxyConfig;
  toAxios(): AxiosProxyConfig;
  toUndici(): UndiciProxyConfig;
  toAntidetect(opts?: { includeScheme?: boolean }): string;
  toCurl(targetUrl?: string): string;
  toJSON(opts?: { maskPassword?: boolean }): {
    scheme: ProxyScheme;
    host: string;
    port: number;
    username: string | null;
    password: string | null;
  };
}

export declare function parseProxy(raw: string, opts?: { defaultScheme?: ProxyScheme | string }): ProxyEndpoint;

export declare function parseProxyList(
  input: string | Iterable<string>,
  opts?: { defaultScheme?: ProxyScheme | string; dedupe?: boolean; strict?: boolean },
): ProxyEndpoint[];

export declare function maskProxy(raw: string, opts?: { defaultScheme?: ProxyScheme | string }): string;

export declare function generateSessionId(length?: number): string;

export interface GeoProxyOptions {
  username: string;
  password: string;
  host?: string | null;
  port?: number | null;
  scheme?: ProxyScheme | string;
  preset?: GeoPreset;
  country?: string | null;
  state?: string | null;
  city?: string | null;
  asn?: string | number | null;
  session?: string | null;
  stickyMinutes?: number | null;
  mode?: string | null;
}

export declare function buildGeoProxy(options: GeoProxyOptions): ProxyEndpoint;

export declare function buildChromiumAuthExtension(
  proxy: string | ProxyEndpoint,
  outputDir: string,
  opts?: { bypassList?: Iterable<string>; extensionName?: string },
): string;
