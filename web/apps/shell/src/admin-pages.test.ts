import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { tokenUrl } from "./admin-pages";
import "./cs-shell-app";
import type { CsShellApp } from "./cs-shell-app";
import { ME, choose, deep, id, mountShell, press, settle, sr, type, words, type Backend } from "./m2-backend.testutil";
import { registerShellMessages } from "./messages";

beforeAll(() => {
  registerShellMessages();
});

afterEach(() => {
  document.body.innerHTML = "";
  history.replaceState(null, "", "/");
});

const auditor = (be: Backend): void => {
  be.state.roles = [
    { role: "admin", subject: { kind: "user", id: id(901) } },
    { role: "auditor", subject: { kind: "user", id: ME } },
  ];
};
const alert = (page: Element): string => words(sr(page).querySelector("p.failure"));

/** Confirms the step-up that is being asked for. */
async function confirm(el: CsShellApp, be: Backend): Promise<void> {
  const dialog = deep<HTMLElementTagNameMap["cs-step-up-dialog"]>(el, "cs-step-up-dialog");
  expect(dialog.open).toBe(true);
  be.state.fresh = true;
  dialog.dispatchEvent(new CustomEvent("cs-step-up-done"));
  await settle(el);
}

describe("access to the administration pages (contract M2 §8.6, §10)", () => {
  it("offers the pages to administrators only, and answers others with not found", async () => {
    const admin = await mountShell("/");
    expect([...sr(deep(admin.el, "cs-nav-rail")).querySelectorAll(".admin a")].map((a) => a.getAttribute("href"))).toEqual(["/#/admin/users", "/#/admin/groups", "/#/admin/roles", "/#/admin/policy"]);
    for (const status of [403, 404]) {
      document.body.innerHTML = "";
      const { el, be } = await mountShell("/#/admin/users", {
        setup: (b) => {
          b.state.adminStatus = status;
        },
      });
      expect(sr(deep(el, "cs-nav-rail")).querySelector(".admin")).toBeNull();
      expect(sr(el).querySelector('[data-state="not-found"]')).not.toBeNull();
      expect(be.reqs.some((r) => r.call.startsWith("GET /api/v2/admin/users"))).toBe(false);
    }
  });

  it("is read-only without admin_write", async () => {
    const { el } = await mountShell("/#/admin/users", { setup: auditor });
    const users = deep(el, "cs-admin-users-page");
    expect(words(deep(users, ".read-only"))).toContain("not change anything");
    expect(sr(users).querySelector(".new-user")).toBeNull();
    await press(deep(users, `tr[data-user="${id(901)}"] cs-button`));
    expect(sr(users).querySelectorAll("cs-dialog.user form, .disable, .setup-link, .recovery")).toHaveLength(0);
    for (const [section, controls] of [["groups", ".new-group, .add-members, .remove"], ["roles", ".grant, .remove"], ["policy", ".save-policy"]] as const) {
      el.go(`/#/admin/${section}`);
      await settle(el);
      const page = deep(el, `cs-admin-${section}-page`);
      if (section === "groups") await press(deep(page, "cs-button.open-group"));
      expect(sr(page).querySelectorAll(controls), section).toHaveLength(0);
      expect(sr(page).querySelector(".read-only")).not.toBeNull();
    }
    expect(deep<HTMLSelectElement>(el, "cs-admin-policy-page", "#link_sharing").disabled).toBe(true);
  });

  it("turns read-only when the server refuses a change", async () => {
    const { el, be } = await mountShell("/#/admin/policy");
    const page = deep(el, "cs-admin-policy-page");
    await choose(deep(page, "#link_sharing"), "deny");
    be.state.adminStatus = 403;
    await press(deep(page, "cs-button.save-policy"));
    await settle(el);
    expect(deep<HTMLElementTagNameMap["cs-error-banner"]>(page, "cs-error-banner").problem?.code).toBe("permission_denied");
    expect(sr(page).querySelector(".save-policy")).toBeNull();
  });
});

describe("users page", () => {
  const page = (el: CsShellApp): HTMLElementTagNameMap["cs-admin-users-page"] => deep(el, "cs-admin-users-page");
  const listed = (el: CsShellApp): string[] => [...sr(page(el)).querySelectorAll("tbody tr")].map((r) => words(r.querySelector("th")));

  it("lists, searches and filters", async () => {
    const { el, be } = await mountShell("/#/admin/users");
    expect(listed(el)).toEqual(["Alice", "Bob", "gina@partner.test"]);
    await choose(deep(page(el), "#kind"), "guest");
    expect(listed(el)).toEqual(["gina@partner.test"]);
    await type(deep(page(el), "cs-text-field.search"), "bo");
    await vi.waitFor(() => {
      expect(be.calls("GET /api/v2/admin/users").at(-1)?.query.get("q")).toBe("bo");
    });
    await settle(el);
    expect(words(deep(page(el), ".none"))).toBe("No users found.");
  });

  it("creates a guest after a step-up and shows the setup link once", async () => {
    const { el, be } = await mountShell("/#/admin/users", {
      setup: (b) => {
        b.state.fresh = false;
      },
    });
    const copied = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
    await press(deep(page(el), "cs-button.new-user"));
    await press(deep(page(el), "cs-button.submit-user"));
    expect(be.calls("POST /api/v2/admin/users")).toHaveLength(0);
    await type(deep(page(el), "cs-text-field.login"), "bob");
    await choose(deep(page(el), "#new-kind"), "guest");
    await press(deep(page(el), "cs-button.submit-user"));
    await confirm(el, be);
    expect(alert(page(el))).toBe("This login is already in use.");
    await type(deep(page(el), "cs-text-field.login"), "hal@partner.test");
    await press(deep(page(el), "cs-button.submit-user"));
    await settle(el);
    expect(be.calls("POST /api/v2/admin/users").at(-1)?.body).toEqual({ login: "hal@partner.test", kind: "guest" });
    expect(listed(el)).toContain("hal@partner.test");
    await press(deep(page(el), "cs-button.setup-link"));
    const url = deep<HTMLInputElement>(page(el), ".secret-url").value;
    expect(url).toBe(tokenUrl("setup", "rt1.setup"));
    expect(url).toMatch(/#\/register\/rt1\.setup$/);
    await press(deep(page(el), "cs-button.copy-secret"));
    expect(copied).toHaveBeenCalledWith(url);
    await press(deep(page(el), "cs-button.close-user"));
    expect(page(el).secret).toBeUndefined();
    await press(deep(page(el), "tr:last-child cs-button.open-user"));
    expect(sr(page(el)).querySelector(".secret")).toBeNull();
    for (const store of [localStorage, sessionStorage]) {
      expect(Array.from({ length: store.length }, (_, i) => store.getItem(store.key(i) ?? "")).join()).not.toContain("rt1.");
    }
    copied.mockRestore();
  });

  it("changes only the edited fields by version; a stale one offers the present state", async () => {
    const { el, be } = await mountShell("/#/admin/users");
    const bob = be.state.users[1]!;
    const patches = (): unknown[] => be.calls(`PATCH /api/v2/admin/users/${bob.id}`).map((r) => [r.ifMatch, r.body]);
    await press(deep(page(el), `tr[data-user="${bob.id}"] cs-button`));
    await type(deep(page(el), "cs-text-field.email"), "bob@new.test");
    await press(deep(page(el), "cs-button.save-user"));
    // A new address is not a verified one.
    expect(patches()).toEqual([['"1"', { email: "bob@new.test", email_verified: false }]]);
    bob.version = 8;
    bob.display_name = "Robert";
    await type(deep(page(el), "cs-text-field.display-name"), "Bobby");
    await press(deep(page(el), "cs-button.save-user"));
    await press(deep(page(el), "cs-button.reload-user"));
    expect(page(el).form.display_name).toBe("Robert");
    await type(deep(page(el), "cs-text-field.display-name"), "Bobby");
    await press(deep(page(el), "cs-button.save-user"));
    expect(patches().at(-1)).toEqual(['"8"', { display_name: "Bobby" }]);
    expect(listed(el)).toContain("Bobby");
  });

  it("disables only after a confirmation, enables again, and starts a recovery for active users", async () => {
    const { el, be } = await mountShell("/#/admin/users");
    const bob = be.state.users[1]!;
    await press(deep(page(el), `tr[data-user="${bob.id}"] cs-button`));
    // They have set up their account.
    expect(sr(page(el)).querySelector(".setup-link")).toBeNull();
    await press(deep(page(el), "cs-button.recovery"));
    expect(deep<HTMLInputElement>(page(el), ".secret-url").value).toMatch(/#\/recover\/rt1\.recovery$/);
    await press(deep(page(el), "cs-button.disable"));
    expect(bob.state).toBe("active");
    await press(deep(page(el), "cs-button.confirm-disable"));
    expect(bob.state).toBe("disabled");
    expect(sr(page(el)).querySelector(".recovery, .setup-link")).toBeNull();
    await press(deep(page(el), "cs-button.enable"));
    expect(bob.state).toBe("active");
  });

  it("explains a cancelled step-up and changes nothing", async () => {
    const { el, be } = await mountShell("/#/admin/users", {
      setup: (b) => {
        b.state.fresh = false;
      },
    });
    await press(deep(page(el), `tr[data-user="${id(901)}"] cs-button`));
    await press(deep(page(el), "cs-button.recovery"));
    deep(el, "cs-step-up-dialog").dispatchEvent(new CustomEvent("cs-step-up-cancel"));
    await settle(el);
    expect(alert(page(el)).length).toBeGreaterThan(0);
    expect(sr(page(el)).querySelector(".secret")).toBeNull();
    expect(be.calls(`POST /api/v2/admin/users/${id(901)}/recovery`)).toHaveLength(1);
  });
});

describe("groups page", () => {
  it("creates a group and adds and removes members by name", async () => {
    const { el, be } = await mountShell("/#/admin/groups");
    const page = deep<HTMLElementTagNameMap["cs-admin-groups-page"]>(el, "cs-admin-groups-page");
    await press(deep(page, "cs-button.open-group"));
    await settle(el);
    expect(words(deep(page, ".members li"))).toContain("Bob");
    page.picks = [
      { kind: "user", id: id(902), label: "Gina", guest: true },
      { kind: "group", id: id(800), label: "Staff" },
    ];
    await settle(el);
    await press(deep(page, "cs-button.add-members"));
    await settle(el);
    // Gina was added; the group itself could not be, and stays chosen.
    expect(alert(page)).toContain("A group cannot contain itself");
    expect(page.picks.map((p) => p.label)).toEqual(["Staff"]);
    expect([...sr(page).querySelectorAll(".members li")].map((l) => words(l.querySelector("span")))).toEqual(["Bob bob", "gina@partner.test Guest"]);
    await press(deep(page, `.members li[data-subject="${id(901)}"] cs-button.remove`));
    await settle(el);
    expect(be.state.members.get(id(800))).toEqual([{ kind: "user", id: id(902) }]);

    await press(deep(page, "cs-button.new-group"));
    await type(deep(page, "cs-name-dialog", "cs-text-field"), "Board");
    await press(deep(page, "cs-name-dialog", "cs-button.submit"));
    await settle(el);
    expect(words(deep(page, "#members-heading"))).toBe("Members: Board");
    expect(words(deep(page, ".no-members"))).toBe("This group has no members.");
  });
});

describe("roles page", () => {
  it("grants and removes roles, never to guests, and keeps the last administrator", async () => {
    const { el, be } = await mountShell("/#/admin/roles");
    const page = deep<HTMLElementTagNameMap["cs-admin-roles-page"]>(el, "cs-admin-roles-page");
    const role = (r: string): HTMLElement => deep(page, `section[data-role="${r}"]`);
    const picker = role("admin").querySelector("cs-people-picker");
    expect((await picker?.source?.searchUsers("g"))?.items).toEqual([]);
    await press(role("admin").querySelector("cs-button.remove")!);
    await settle(el);
    expect(alert(page)).toContain("last administrator");
    page.picks = { ...page.picks, auditor: [{ kind: "group", id: id(800), label: "Staff" }] };
    await settle(el);
    await press(role("auditor").querySelector("cs-button.grant")!);
    await settle(el);
    expect(be.state.roles).toHaveLength(2);
    expect(words(role("auditor").querySelector("li span"))).toBe("Staff Group");
  });

  it("turns read-only once the caller has given up their own role", async () => {
    const { el } = await mountShell("/#/admin/roles", {
      setup: (be) => {
        be.state.roles.push({ role: "admin", subject: { kind: "user", id: id(901) } }, { role: "auditor", subject: { kind: "user", id: ME } });
      },
    });
    const page = deep(el, "cs-admin-roles-page");
    await press(deep(page, `section[data-role="admin"] li[data-subject="${ME}"] cs-button.remove`));
    await settle(el, 20);
    expect(sr(page).querySelectorAll(".remove, .grant")).toHaveLength(0);
  });
});

describe("policy page", () => {
  it("saves only what changed, by version, and offers a reload when it is stale", async () => {
    const { el, be } = await mountShell("/#/admin/policy");
    const page = deep(el, "cs-admin-policy-page");
    const field = deep<HTMLSelectElement>(page, "#external_sharing");
    expect(field.value).toBe("deny");
    await choose(field, "allow");
    be.state.tenantPolicy.version = 6;
    await press(deep(page, "cs-button.save-policy"));
    await press(deep(page, "cs-button.reload"));
    await settle(el);
    await choose(field, "allow");
    await press(deep(page, "cs-button.save-policy"));
    await settle(el);
    expect(be.calls("PATCH /api/v2/admin/policy").map((r) => [r.ifMatch, r.body])).toEqual([
      ['"3"', { external_sharing: "allow" }],
      ['"6"', { external_sharing: "allow" }],
    ]);
    expect(words(deep(page, ".notice"))).toBe("Saved.");
  });
});
