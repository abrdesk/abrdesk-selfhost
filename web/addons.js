// Add-ons: switches on a computer (docs/PLAN-open-source.md 4.2, 5.2; owner 2026-11-13:
// priced per the plan). Each add-on takes resources; its monthly price is those resources
// through the 4.1 formula without the base (K10). The catalog is in code: a request names an
// add-on, never its image or command. T3 Code is not built yet, so it is not listed.
const CATALOG = {
    // VS Code (code-server) in the computer; D8 proposal: 1 GB, no extra vCPU = $1 a month
    vscode: { name: 'VS Code', ramGb: 1, vcpus: 0, kinds: ['plasma'] },
};

const ADDON_IDS = Object.keys(CATALOG);
const cents = (n) => Math.round(n * 100) / 100;

// The price of resources (memory, cores, disk) on a formula, without its base
const resourcePrice = ({ ramGb = 0, vcpus = 0, diskGb = 0 }, f) =>
    cents(ramGb * f.perGbRam + vcpus * f.perVcpu + diskGb / 10 * f.per10GbDisk);

// The catalog entry of an id, or null (never a prototype property such as "constructor")
const catalog = (id) => (Object.prototype.hasOwnProperty.call(CATALOG, id) ? { id, ...CATALOG[id] } : null);

function requireAddon(id) {
    const a = catalog(id);
    if (!a) throw new Error(`unknown add-on ${id}`);
    return a;
}

const addonFits = (id, kind) => {
    const a = catalog(id);
    return !!a && a.kinds.includes(kind);
};

// The monthly price of an add-on on a formula (billing.js DEFAULT_PRICES.formula or BILLING_PRICES)
const addonPrice = (id, formula) => resourcePrice(requireAddon(id), formula);

// The ids in a store's comma list ("vscode"), [] for none
const idsOf = (s) => (s ? String(s).split(',').filter(Boolean) : []);

// The payment key of one change: the computer, the add-on, the change number and the paid
// period it was priced for. A kept quote under this key is reused only for that period.
const changeKey = (d, addon, seq) => `addon:${d.id}:${addon}:${seq}:${d.paid_until}`;

// The memory the paid add-ons take on top of the computer's package (their ramGb, summed)
const addonMemoryGb = (ids) => ids.reduce((sum, id) => sum + requireAddon(id).ramGb, 0);

module.exports = { ADDON_IDS, catalog, requireAddon, addonFits, addonPrice, resourcePrice, idsOf, changeKey, addonMemoryGb };
