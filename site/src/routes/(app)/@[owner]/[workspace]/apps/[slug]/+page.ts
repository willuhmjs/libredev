// App embed routes run shell-less (spec 12 "/proxy not a route": the server
// serves the traffic; the SPA only links and embeds).
export const load = () => ({ shell: 'bare' as const });
