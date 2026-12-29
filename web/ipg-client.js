// The gateway's client of the card payment service (web/ipg/server.js; docs/SPEC.md 9.5).
// The service holds the Stripe keys and credits the wallet; the gateway only asks it.
class IpgClient {
    constructor({ url, token, fetchImpl = (...a) => fetch(...a) }) {
        if (!url || !token) throw new Error('IPG_URL and IPG_TOKEN are needed');
        Object.assign(this, { url: url.replace(/\/+$/, ''), token, fetchImpl });
    }

    async call(method, ws, path, body) {
        const r = await this.fetchImpl(`${this.url}/v1/workspaces/${encodeURIComponent(ws)}/${path}`, {
            method, signal: AbortSignal.timeout(30000),
            headers: { authorization: 'Bearer ' + this.token, 'content-type': 'application/json' },
            body: body ? JSON.stringify(body) : undefined,
        });
        const json = await r.json().catch(() => ({}));
        if (!r.ok) { const e = new Error(json.error || `payment service answered ${r.status}`); e.status = r.status; throw e; }
        return json;
    }

    card(ws) { return this.call('GET', ws, 'card'); }
    cardSetup(ws, returnUrl, email) { return this.call('POST', ws, 'card/setup', { returnUrl, email }); }
    removeCard(ws) { return this.call('DELETE', ws, 'card'); }
    setAutopay(ws, on) { return this.call('PUT', ws, 'autopay', { on: !!on }); }
    topup(ws, amount, returnUrl, email) { return this.call('POST', ws, 'topup', { amount, returnUrl, email }); }
    portal(ws, returnUrl) { return this.call('POST', ws, 'portal', { returnUrl }); }
    charge(ws, amount, { key, description }) { return this.call('POST', ws, 'charges', { amount, key, description }); }
}

module.exports = { IpgClient };
