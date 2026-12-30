interface Env {
  ASSETS: { fetch(request: Request): Promise<Response> };
}

const prefix = "/nix-rs";

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === prefix || url.pathname.startsWith(`${prefix}/`)) {
      url.pathname = url.pathname.slice(prefix.length) || "/";
    } else if (url.hostname === "osbyrne.me") {
      // The route wildcard includes suffixes and query strings after /nix-rs.
      return fetch(request);
    }

    if (url.pathname === "/") url.pathname = "/index.html";
    return env.ASSETS.fetch(new Request(url, request));
  },
};
