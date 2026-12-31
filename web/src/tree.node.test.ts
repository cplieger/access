import { describe, expect, it } from "vitest";
import { belowKey, belowUser, treeUsers } from "./index.js";
import type { KeyView, TreeNode, UserView } from "./index.js";

const user = (id: number, more: Partial<UserView> = {}): UserView => ({
  id,
  username: `u${String(id)}@home`,
  address_confirmed: false,
  rights: [],
  enabled: true,
  oidc_linked: false,
  owner: false,
  created_at: "2026-12-29T00:00:00Z",
  updated_at: "2026-12-29T00:00:00Z",
  ...more,
});
const key = (id: number, userID: number, lineage: readonly number[] = [id]): KeyView => ({
  id,
  user_id: userID,
  label: `k${String(id)}`,
  prefix: "p",
  suffix: "s",
  rights: [],
  lineage_ids: lineage,
  created_at: "2026-12-29T00:00:00Z",
  paused: false,
  paused_above: false,
});
/** nodes as text, such as "u2(k7(k9(u3)))", a gone one with a question mark. */
const drawn = (nodes: readonly TreeNode[]): string =>
  nodes
    .map((n) => {
      const gone = n.user === undefined && n.key === undefined ? "?" : "";
      const under = n.below.length > 0 ? `(${drawn(n.below)})` : "";
      return `${n.kind === "user" ? "u" : "k"}${String(n.id)}${gone}${under}`;
    })
    .join(" ");

// root 1 invited sam 2; sam's key 7 made key 9, which made kim 3; kim invited lou 4; sam invited
// pat 5; ann 6 came by herself.
const manager = [{ name: "users", counts: true }];
const people = [
  user(1, { owner: true, self: true }),
  user(2, { made_by: [{ user: 1 }], rights: manager }),
  user(3, { made_by: [{ user: 1 }, { user: 2 }, { key: 7 }, { key: 9 }] }),
  user(4, { made_by: [{ user: 1 }, { user: 2 }, { key: 7 }, { key: 9 }, { user: 3 }] }),
  user(5, { made_by: [{ user: 1 }, { user: 2 }] }),
  user(6),
];
const keys = [key(7, 2), key(9, 2, [7, 9]), key(8, 5), key(10, 6)];

describe("belowUser and belowKey", () => {
  it("show everybody and every key below one", () => {
    expect(drawn(belowUser(people, keys, 2))).toBe("k7(k9(u3(u4))) u5(k8)");
    expect(drawn(belowKey(people, keys, 7))).toBe("k9(u3(u4))");
    expect(drawn(belowUser(people, keys, 4))).toBe("");
    expect(drawn(belowUser(people, keys, 6))).toBe("k10");
    expect(treeUsers(belowUser(people, keys, 2))).toEqual([3, 4, 5]);
  });

  it("keep the tree together once somebody or a key in the middle is gone", () => {
    const left = people.filter((u) => u.id !== 2 && u.id !== 3);
    const nodes = belowUser(
      left,
      keys.filter((k) => k.user_id !== 2),
      1,
    );
    expect(drawn(nodes)).toBe("u2?(k7?(k9?(u3?(u4))) u5(k8))");
    expect(treeUsers(nodes)).toEqual([4, 5]);
    expect(drawn(belowUser(left, [], 2))).toBe("k7?(k9?(u3?(u4))) u5");
    expect(drawn(belowKey(left, [], 9))).toBe("u3?(u4)");
  });

  it("say what somebody who is gone was called when they invited others", () => {
    const names = (nodes: readonly TreeNode[]): (string | undefined)[] =>
      nodes.flatMap((n) => [n.name, ...names(n.below)]);
    const way = [
      { user: 2, name: "sam@home" },
      { key: 7, name: "backup script" },
    ];
    const lou = user(4, { made_by: [...way, { user: 3, name: "kim@home" }] });
    expect(names(belowUser([lou], [], 2))).toEqual(["backup script", "kim@home", undefined]);
  });

  it("say who cannot be ticked, by who asks", () => {
    const locks = (nodes: readonly TreeNode[]): (string | undefined)[] =>
      nodes.flatMap((n) => [n.locked, ...locks(n.below)]);
    expect(locks(belowUser(people, [], 1))).toEqual(Array(6).fill(undefined));
    const asked = people.map((u) => ({ ...u, self: u.id === 5, owner: u.id === 1 || u.id === 3 }));
    expect(locks(belowUser(asked, [], 1))).toEqual([
      "manages_people",
      undefined, // the two keys
      undefined,
      "owner",
      undefined,
      "self",
    ]);
  });

  it("find the first of a way of a hundred steps", () => {
    const way = Array.from({ length: 100 }, (_, i) => ({ user: i + 10 }));
    expect(treeUsers(belowUser([user(500, { made_by: way })], [], 10))).toEqual([500]);
  });
});
