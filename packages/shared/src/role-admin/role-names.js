import { BUILT_IN_ROLES, PLATFORM_ROLES } from "../roles.js";

/**
 * Role-name rules of the custom-role feature (docs/modules/identity-access-admin/SPEC.md 16 D1 point 7, IAA-047, threat TH-19).
 * Two names are the same name when their NORMALISED forms are equal: Unicode NFKC, case folded, control and zero-width characters
 * removed, runs of whitespace collapsed to one space, trimmed. The SQL function `qm_normalize_role_name` of migration
 * `20261201120000_iaa_custom_roles` is the same function (used only to backfill and to fill rows that arrive without a normalised name).
 */

/** A global character class from code point ranges, written as ASCII escapes. @param {Array<[number, number?]>} ranges @param {string} [suffix] */
function charClass(ranges, suffix = "") {
  const esc = (c) => `\\u${c.toString(16).padStart(4, "0")}`;
  return new RegExp(
    `[${ranges.map(([a, b]) => esc(a) + (b === undefined ? "" : `-${esc(b)}`)).join("")}]${suffix}`,
    "g",
  );
}

/** Characters removed (controls other than whitespace, soft hyphen, zero-width and bidi marks, the byte order mark). */
const REMOVED = charClass([
  [0x01, 0x08],
  [0x0e, 0x1f],
  [0x7f, 0x84],
  [0x86, 0x9f],
  [0xad],
  [0x180e],
  [0x200b, 0x200f],
  [0x202a, 0x202e],
  [0x2060, 0x2064],
  [0x2066, 0x206f],
  [0xfeff],
]);
/** Whitespace folded to one space (NFKC already maps the no-break and typographic spaces to U+0020). */
const SPACES = charClass([[0x20], [0x09, 0x0d], [0x85], [0x2028], [0x2029]], "+");

/** The comparison form of a role name. @param {string} name @returns {string} */
export const normalizeRoleName = (name) =>
  String(name)
    .normalize("NFKC")
    .toUpperCase()
    .toLowerCase()
    .replace(REMOVED, "")
    .replace(SPACES, " ")
    .replace(/^ +| +$/g, "");

/** Whether a name carries a character that normalisation would delete (refused at input: the author is told, nothing is stripped silently). @param {string} name */
export const hasHiddenCharacters = (name) => new RegExp(REMOVED.source).test(String(name));

/** The normalised built-in names, their slugs and the platform role names: a custom role may never carry one (reserved). */
export const RESERVED_ROLE_NAMES = Object.freeze(
  [
    ...new Set(
      [...BUILT_IN_ROLES, ...PLATFORM_ROLES].flatMap((role) => [
        normalizeRoleName(role.name),
        normalizeRoleName(role.key),
        normalizeRoleName(role.key.replaceAll("_", " ")),
      ]),
    ),
  ].sort(),
);

const RESERVED = new Set(RESERVED_ROLE_NAMES);

/** Whether the name is a reserved built-in name (compared on the normalised form). @param {string} name */
export const isReservedRoleName = (name) => RESERVED.has(normalizeRoleName(name));

/** Bounds of a custom role name (characters, after collapsing whitespace). */
export const ROLE_NAME_MIN = 3;
export const ROLE_NAME_MAX = 64;
export const ROLE_DESCRIPTION_MAX = 500;

/** The stored display form of a name: whitespace collapsed and trimmed, otherwise as typed. @param {string} name */
export const displayRoleName = (name) =>
  String(name)
    .replace(SPACES, " ")
    .replace(/^ +| +$/g, "");
