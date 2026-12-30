import type { KeyView, MakerView, UserView } from "./wire.js";

/**
 * Why a deletion cannot take a user along: an owner is deleted alone, somebody who manages
 * people only by an owner, and nobody deletes themselves in a list.
 */
export type TreeLock = "owner" | "manages_people" | "self";

/** A user or a key below another one, by what made or invited it. */
export interface TreeNode {
  readonly kind: "user" | "key";
  readonly id: number;
  /** Absent for a key, and for a user who is deleted: name them by `name`. */
  readonly user?: UserView;
  /** Absent for a user, and for a key that is revoked. A key goes with its user and is never ticked. */
  readonly key?: KeyView;
  /** What it was called when it made or invited somebody below: a username or a key's label. */
  readonly name?: string;
  readonly locked?: TreeLock;
  readonly below: readonly TreeNode[];
}

type Draft = TreeNode & { readonly below: Draft[]; name?: string };

/**
 * Everybody and every key that came by the user id, from the lists of adminUsers and adminKeys. The
 * user may be deleted already.
 */
export function belowUser(
  users: readonly UserView[],
  keys: readonly KeyView[],
  id: number,
): readonly TreeNode[] {
  return below(users, keys, { user: id });
}

/** belowUser for the key id, which may be revoked already. */
export function belowKey(
  users: readonly UserView[],
  keys: readonly KeyView[],
  id: number,
): readonly TreeNode[] {
  return below(users, keys, { key: id });
}

/**
 * The IDs of the users in nodes and below them: what adminDeleteUsers lists for a whole tree. With
 * somebody locked among them the whole cannot be deleted.
 */
export function treeUsers(nodes: readonly TreeNode[]): readonly number[] {
  return nodes.flatMap((n) => [...(n.user ? [n.id] : []), ...treeUsers(n.below)]);
}

function below(
  users: readonly UserView[],
  keys: readonly KeyView[],
  root: MakerView,
): readonly TreeNode[] {
  const people = new Map(users.map((u) => [u.id, u]));
  const secrets = new Map(keys.map((k) => [k.id, k]));
  const owner = users.some((u) => u.self === true && u.owner);
  const drafts = new Map<string, Draft>();
  const at = (m: MakerView): Draft => {
    const step = stepOf(m);
    const node = drafts.get(step) ?? draft(m, people, secrets, owner);
    drafts.set(step, node);
    if (m.name !== undefined) {
      node.name ??= m.name;
    }
    return node;
  };
  // A step has the same steps before it in every way, so each node hangs in one place.
  const hang = (way: readonly MakerView[]): void => {
    const from = way.findIndex((m) => stepOf(m) === stepOf(root));
    if (from < 0) {
      return;
    }
    let parent = at(root);
    for (const m of way.slice(from + 1)) {
      const child = at(m);
      if (!parent.below.includes(child)) {
        parent.below.push(child);
      }
      parent = child;
    }
  };
  for (const u of users) {
    hang([...(u.made_by ?? []), { user: u.id }]);
  }
  for (const k of keys) {
    const holder = people.get(k.user_id)?.made_by ?? [];
    hang([...holder, { user: k.user_id }, ...k.lineage_ids.map((key) => ({ key }))]);
  }
  return at(root).below;
}

function stepOf(m: MakerView): string {
  return m.user === undefined ? `key ${String(m.key)}` : `user ${String(m.user)}`;
}

function draft(
  m: MakerView,
  people: ReadonlyMap<number, UserView>,
  secrets: ReadonlyMap<number, KeyView>,
  byOwner: boolean,
): Draft {
  if (m.user === undefined) {
    const id = m.key ?? 0;
    const key = secrets.get(id);
    return { kind: "key", id, ...(key && { key }), below: [] };
  }
  const user = people.get(m.user);
  const locked = user && lockOf(user, byOwner);
  return {
    kind: "user",
    id: m.user,
    ...(user && { user }),
    ...(locked && { locked }),
    below: [],
  };
}

function lockOf(u: UserView, byOwner: boolean): TreeLock | undefined {
  if (u.self === true) {
    return "self";
  }
  if (u.owner) {
    return "owner";
  }
  const manages = u.rights.some((r) => r.name === "users" && r.counts);
  return manages && !byOwner ? "manages_people" : undefined;
}
