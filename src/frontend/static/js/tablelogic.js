// Pure table helpers (no DOM): filtering, stable sorting, pagination and URL state.
// They only read the rows they are given and never modify run data.

const RESERVED = new Set(["q", "sort", "dir", "page"]);

const isMissing = (v) => v === null || v === undefined || v === "" || (typeof v === "number" && Number.isNaN(v));

export function compareValues(a, b) {
  if (typeof a === "number" && typeof b === "number") return a - b;
  return String(a).localeCompare(String(b), undefined, { numeric: true, sensitivity: "base" });
}

export function queryRows(rows, { query = "", searchKeys = [], filters = {}, sortKey = null, sortDir = "asc", sortValues = {} } = {}) {
  const needle = String(query).trim().toLowerCase();
  let list = rows.filter((row) => {
    if (needle && !searchKeys.some((key) => String(row[key] ?? "").toLowerCase().includes(needle))) return false;
    return Object.entries(filters).every(([key, value]) => !value || String(row[key]) === value);
  });
  if (sortKey) {
    const dir = sortDir === "desc" ? -1 : 1;
    const read = sortValues[sortKey] || ((row) => row[sortKey]);
    list = list
      .map((row, index) => ({ row, index, value: read(row) }))
      .sort((x, y) => {
        const mx = isMissing(x.value);
        const my = isMissing(y.value);
        if (mx || my) return mx === my ? x.index - y.index : mx ? 1 : -1; // missing values always last
        return compareValues(x.value, y.value) * dir || x.index - y.index;
      })
      .map((entry) => entry.row);
  }
  return list;
}

export function paginate(list, page, pageSize) {
  const pages = Math.max(1, Math.ceil(list.length / pageSize));
  const current = Math.min(Math.max(1, Number.isInteger(page) ? page : 1), pages);
  const start = (current - 1) * pageSize;
  return { page: current, pages, start, items: list.slice(start, start + pageSize) };
}

export function stateToQuery(state, filterKeys = []) {
  const params = new URLSearchParams();
  if (state.query) params.set("q", state.query);
  for (const key of filterKeys) if (state.filters[key]) params.set(key, state.filters[key]);
  if (state.sortKey) { params.set("sort", state.sortKey); params.set("dir", state.sortDir === "desc" ? "desc" : "asc"); }
  if (state.page > 1) params.set("page", String(state.page));
  return params;
}

export function queryToState(query = {}, { filterOptions = {}, sortKeys = [] } = {}) {
  const state = { query: "", filters: {}, sortKey: null, sortDir: "asc", page: 1 };
  if (typeof query.q === "string") state.query = query.q.slice(0, 120);
  for (const [key, options] of Object.entries(filterOptions)) {
    if (!RESERVED.has(key) && typeof query[key] === "string" && options.includes(query[key])) state.filters[key] = query[key];
  }
  if (typeof query.sort === "string" && sortKeys.includes(query.sort)) {
    state.sortKey = query.sort;
    state.sortDir = query.dir === "desc" ? "desc" : "asc";
  }
  const page = Number(query.page);
  if (Number.isInteger(page) && page > 1 && page < 100000) state.page = page;
  return state;
}
