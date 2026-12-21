// Loads page modules on first use and keeps the rendered-page function for later visits.
export function createPageLoader(loaders) {
  const ready = new Map();
  const pending = new Map();
  return {
    isReady: (id) => ready.has(id),
    get: (id) => ready.get(id) ?? null,
    knows: (id) => Object.hasOwn(loaders, id),
    load(id) {
      if (ready.has(id)) return Promise.resolve(ready.get(id));
      if (!Object.hasOwn(loaders, id)) return Promise.resolve(null);
      if (!pending.has(id)) {
        pending.set(id, Promise.resolve().then(loaders[id]).then((render) => {
          if (typeof render !== "function") throw new TypeError(`The page "${id}" has no renderer.`);
          ready.set(id, render);
          return render;
        }).finally(() => pending.delete(id)));
      }
      return pending.get(id);
    },
  };
}
