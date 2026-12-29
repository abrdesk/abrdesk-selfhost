// The gateway's metrics for Prometheus (docs/SPEC.md 9.4 N3), in the text format, with no
// outside library. Counters count events; gauges are read from the gateway's state each
// time Prometheus asks. Served on a private port (METRICS_PORT), never through Traefik.
const esc = (v) => String(v).replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
const labelText = (labels) => {
    const keys = Object.keys(labels || {});
    return keys.length ? '{' + keys.map((k) => `${k}="${esc(labels[k])}"`).join(',') + '}' : '';
};

class Metrics {
    constructor() { this.items = []; }

    counter(name, help, labelNames = []) {
        const values = new Map();
        if (!labelNames.length) values.set('', 0);
        this.items.push({ name, help, type: 'counter', lines: () => [...values].map(([k, v]) => `${name}${k} ${v}`) });
        return { inc: (labels = {}, by = 1) => { const k = labelText(labels); values.set(k, (values.get(k) || 0) + by); } };
    }

    // read() -> [[labels, value], ...], or a number for a gauge without labels
    gauge(name, help, read) {
        this.items.push({
            name, help, type: 'gauge',
            lines: () => {
                const v = read();
                const rows = typeof v === 'number' ? [[{}, v]] : v;
                return rows.filter(([, x]) => typeof x === 'number' && Number.isFinite(x)).map(([l, x]) => `${name}${labelText(l)} ${x}`);
            },
        });
    }

    render() {
        const out = [];
        for (const it of this.items) {
            let lines;
            try { lines = it.lines(); } catch (e) { continue; }   // one bad gauge never breaks the page
            out.push(`# HELP ${it.name} ${it.help}`, `# TYPE ${it.name} ${it.type}`, ...lines);
        }
        return out.join('\n') + '\n';
    }
}

module.exports = { Metrics };
