// Public surface of the data-model explorer module (from the er-data-model skill). The page mounts <ErExplorer />;
// the adapter is the only app-specific part.
export { ErExplorer } from "./ErExplorer";
export type { ErExplorerProps } from "./ErExplorer";
export { DOMAIN_RULES, toErModel, humanize, inferPrimaryKey, parseEnd, TABLE_LABELS } from "./adapter";
export { DEFAULT_LANES, PRODUCTS } from "./config";
export { layoutEr, focusOf, gridOf } from "./layout";
export type { ErLayout } from "./layout";
export { LEVELS, LEVEL_META } from "./types";
export type {
  ErArchEdge, ErArchNode, ErColumn, ErDomain, ErEnd, ErFocus, ErLane, ErLevel, ErModel, ErRelationship, ErTable,
} from "./types";
