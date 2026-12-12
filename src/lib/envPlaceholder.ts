/**
 * True when `value` has the shape of an unexpanded `${VAR_NAME}` placeholder
 * (surrounding whitespace tolerated). This is a SHAPE check only — it cannot
 * distinguish a placeholder `expandEnvVar` (config.ts) left untouched because the
 * variable was unset from a resolved value that genuinely IS that literal
 * text (e.g. an environment variable deliberately set to the string
 * `${X}`). Callers rely on the former being the overwhelmingly common case
 * when this runs on output that has already passed through
 * `expandEnvVar`/`expandEnvVarsDeep`.
 */
export function isUnresolvedEnvPlaceholder(value: unknown): boolean {
	return typeof value === 'string' && /^\$\{[^}]*\}$/.test(value.trim());
}

/** True for a string left unset: blank, or a `${VAR}` placeholder whose variable was not set. */
export function isUnsetConfigValue(value: unknown): boolean {
	return typeof value === 'string' && (value.trim() === '' || isUnresolvedEnvPlaceholder(value));
}
