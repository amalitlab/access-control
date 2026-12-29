/**
 * Unit tests for `resolveMemoryAuthorization` — spec 023-app-shape.
 *
 * Covers the 16 cases enumerated in
 * `spec-kits/specs/023-app-shape/contracts/authorization-predicate.md`
 * §"Test plan for this module". Two critical regression tests are
 * explicitly named:
 *
 *   - "FR-034 trust boundary" — Agent acting for owner who is NOT an
 *     AppMember of the Memory's App MUST be denied (`no-share`). Catches
 *     the security bug where Step 3a's owner-bypass would otherwise let
 *     an Agent claiming `actingForUserId === memory.userId` bypass
 *     Step 3b's AppMember + AppAgent gates.
 *
 *   - "FR-035 cross-user denial" — Agent acting for user A reads user
 *     B's Memory → denied (B's Memory has no MemoryShare for A).
 *
 * The predicate is a pure function over the injected `AuthDeps`, so
 * tests use deterministic in-memory fakes — no DB required.
 */

import { describe, it, expect } from 'vitest';
import {
  resolveMemoryAuthorization,
  type AuthContext,
  type AuthDeps,
  type AuthResult,
  type MemoryForAuth,
  type Op,
} from './memoryAuthorization.js';
import type { LifecycleLike } from './lifecycle.js';

// ─── Fake AuthDeps builder ─────────────────────────────────────────────

type FakeState = {
  subscriptions: Map<string, LifecycleLike>;
  appMembers: Map<string, { role: string }>;
  appAgents: Set<string>;
  memoryShares: Map<string, { role: 'reader' | 'writer' }>;
  memoryMembers: Map<string, { role: 'reader' | 'writer' | 'owner' }>;
  knowledgeResult?: AuthResult;
};

function emptyState(): FakeState {
  return {
    subscriptions: new Map(),
    appMembers: new Map(),
    appAgents: new Set(),
    memoryShares: new Map(),
    memoryMembers: new Map(),
  };
}

function makeDeps(state: FakeState): AuthDeps {
  return {
    getAgentSubscription: async (userId, agentId) =>
      state.subscriptions.get(`${userId}:${agentId}`) ?? null,
    getAppMember: async (appId, userId) =>
      state.appMembers.get(`${appId}:${userId}`) ?? null,
    getAppAgent: async (appId, agentId) =>
      state.appAgents.has(`${appId}:${agentId}`) ? { exists: true } : null,
    getMemoryShare: async (memoryId, granteeId) =>
      state.memoryShares.get(`${memoryId}:${granteeId}`) ?? null,
    getMemoryMember: async (memoryId, userId) =>
      state.memoryMembers.get(`${memoryId}:${userId}`) ?? null,
    evaluateKnowledgeAccess: async () =>
      state.knowledgeResult ?? { allowed: true },
  };
}

const PAST = new Date('2026-04-01T00:00:00Z');
const ACTIVE_SUB: LifecycleLike = { activatedAt: PAST, revokedAt: null, expiresAt: null };

// Memory factories.
function personalMemory(overrides: Partial<MemoryForAuth> = {}): MemoryForAuth {
  return {
    id: 'mem-personal-1',
    class: 'personal',
    visibility: null,
    userId: 'alice',
    appId: 'app-juno-mm',
    userMemoryOfAgentId: 'juno',
    ...overrides,
  };
}

function appMemory(overrides: Partial<MemoryForAuth> = {}): MemoryForAuth {
  return {
    id: 'mem-app-1',
    class: 'app',
    visibility: null,
    userId: null,
    appId: 'app-1',
    userMemoryOfAgentId: 'juno',
    ...overrides,
  };
}

function systemMemory(overrides: Partial<MemoryForAuth> = {}): MemoryForAuth {
  return {
    id: 'mem-system-1',
    class: 'system',
    visibility: null,
    userId: null,
    appId: null,
    userMemoryOfAgentId: null,
    ...overrides,
  };
}

function groupMemory(overrides: Partial<MemoryForAuth> = {}): MemoryForAuth {
  return {
    id: 'mem-group-1',
    class: 'group',
    visibility: 'GROUP',
    userId: null,
    appId: 'app-1',
    userMemoryOfAgentId: null,
    ...overrides,
  };
}

function knowledgeMemory(overrides: Partial<MemoryForAuth> = {}): MemoryForAuth {
  return {
    id: 'mem-knowledge-1',
    class: 'knowledge',
    visibility: 'ORGANIZATION',
    userId: null,
    appId: null,
    userMemoryOfAgentId: null,
    ...overrides,
  };
}

function privateMemory(overrides: Partial<MemoryForAuth> = {}): MemoryForAuth {
  return {
    id: 'mem-private-1',
    class: 'private',
    visibility: null,
    userId: 'alice',
    appId: 'app-juno-mm',
    userMemoryOfAgentId: 'juno',
    ...overrides,
  };
}

function ctx(overrides: Partial<AuthContext> = {}): AuthContext {
  return {
    callerUserId: 'alice',
    callingAppId: null,
    ...overrides,
  };
}

async function run(state: FakeState, memory: MemoryForAuth, c: AuthContext, op: Op = 'read') {
  return resolveMemoryAuthorization(makeDeps(state), memory, c, op);
}

// ─── Tests ──────────────────────────────────────────────────────────────

describe('resolveMemoryAuthorization', () => {
  // Helper: most personal-class cases require an active subscription
  // for alice→juno. Group/app/system/knowledge cases don't depend on
  // a subscription for the license check.
  function stateWithAliceSub(): FakeState {
    const s = emptyState();
    s.subscriptions.set('alice:juno', ACTIVE_SUB);
    return s;
  }

  // 1. License: 034-memory-class-access moved the AgentSubscription check off
  // the direct-owner path and onto the agent-on-behalf path.
  it('allows a direct owner personal-class call WITHOUT a subscription', async () => {
    const result = await run(emptyState(), personalMemory(), ctx({ callerUserId: 'alice' }));
    expect(result).toEqual({ allowed: true });
  });

  it('denies agent-on-behalf personal access when no AgentSubscription exists', async () => {
    const s = emptyState();
    s.appMembers.set('app-juno-mm:alice', { role: 'member' });
    s.appAgents.add('app-juno-mm:juno');
    const result = await run(
      s,
      personalMemory(),
      ctx({
        callerUserId: 'alice',
        actingForUserId: 'alice',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'no-subscription' });
  });

  // 2. System read.
  it('allows read on system memory (no license needed for system)', async () => {
    const result = await run(emptyState(), systemMemory(), ctx(), 'read');
    expect(result).toEqual({ allowed: true });
  });

  // 3. System write denied.
  it('denies write on system memory (wrong-class)', async () => {
    const result = await run(emptyState(), systemMemory(), ctx(), 'write');
    expect(result).toEqual({ allowed: false, reason: 'wrong-class' });
  });

  // 4. App: AppMember allowed.
  it('allows app-class read/write when caller is an AppMember', async () => {
    const s = emptyState();
    s.appMembers.set('app-1:alice', { role: 'guide' });
    expect(await run(s, appMemory(), ctx({ callerUserId: 'alice' }), 'read')).toEqual({ allowed: true });
    expect(await run(s, appMemory(), ctx({ callerUserId: 'alice' }), 'write')).toEqual({ allowed: true });
  });

  // 5. App: non-AppMember denied.
  it('denies app-class when caller is not an AppMember', async () => {
    const result = await run(emptyState(), appMemory(), ctx({ callerUserId: 'mallory' }));
    expect(result).toEqual({ allowed: false, reason: 'not-app-member' });
  });

  // 6. Knowledge: defers to evaluateKnowledgeAccess.
  it('defers knowledge-class to the injected evaluateKnowledgeAccess hook', async () => {
    const s = emptyState();
    s.knowledgeResult = { allowed: false, reason: 'invalid-context' };
    const result = await run(s, knowledgeMemory(), ctx());
    expect(result).toEqual({ allowed: false, reason: 'invalid-context' });
  });

  // 7. Personal — owner (direct call) allowed.
  it('allows owner direct-call on personal memory (Step 3a — owner-bypass)', async () => {
    const s = stateWithAliceSub();
    const result = await run(s, personalMemory({ userId: 'alice' }), ctx({ callerUserId: 'alice' }), 'write');
    expect(result).toEqual({ allowed: true });
  });

  // 8. CRITICAL — FR-034 trust boundary regression test.
  // Agent acts for owner alice on alice's memory, but alice is NOT an
  // AppMember of the Memory's App. Owner-bypass (Step 3a) MUST NOT fire
  // because actingForUserId is set; Step 3b's AppMember gate denies; the
  // MemoryShare fallback (Step 3c) finds nothing → no-share.
  it('denies Agent-acting-for-owner when the principal is NOT an AppMember (FR-034)', async () => {
    const s = stateWithAliceSub();
    s.appAgents.add('app-juno-mm:juno'); // Agent is installed
    // No app_members entry for alice in app-juno-mm
    const result = await run(
      s,
      personalMemory(),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'no-share' });
  });

  // 9. Personal — implicit Agent-write happy path.
  it('allows implicit Agent-write when all five FR-034 conditions hold', async () => {
    const s = stateWithAliceSub();
    s.appAgents.add('app-juno-mm:juno');
    s.appMembers.set('app-juno-mm:alice', { role: 'mentee' });
    const result = await run(
      s,
      personalMemory(),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
      'write',
    );
    expect(result).toEqual({ allowed: true });
  });

  // 10. Personal — implicit fails when AppAgent missing.
  it('denies implicit Agent-write when AppAgent row is missing', async () => {
    const s = stateWithAliceSub();
    s.appMembers.set('app-juno-mm:alice', { role: 'mentee' });
    // No app_agents entry — Agent is not installed in this App.
    const result = await run(
      s,
      personalMemory(),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'no-share' });
  });

  // 11. Personal — a second installed Agent needs its own active license.
  it('denies implicit Agent-write when only the provenance Agent is licensed', async () => {
    const s = stateWithAliceSub();
    s.appAgents.add('app-juno-mm:juno');
    s.appAgents.add('app-juno-mm:tickfinder');
    s.appMembers.set('app-juno-mm:alice', { role: 'mentee' });
    const result = await run(
      s,
      personalMemory({ userMemoryOfAgentId: 'juno' }),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'tickfinder', // installed but unlicensed
        actingForUserId: 'alice',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'no-subscription' });
  });

  // 12. Personal — cross-user MemoryShare reader.
  it('allows cross-user read via MemoryShare(reader); denies write with insufficient-role', async () => {
    const s = stateWithAliceSub();
    s.subscriptions.set('mentor-a:juno', ACTIVE_SUB);
    s.memoryShares.set('mem-personal-1:mentor-a', { role: 'reader' });
    const readResult = await run(
      s,
      personalMemory({ id: 'mem-personal-1' }),
      ctx({ callerUserId: 'mentor-a' }),
      'read',
    );
    expect(readResult).toEqual({ allowed: true });
    const writeResult = await run(
      s,
      personalMemory({ id: 'mem-personal-1' }),
      ctx({ callerUserId: 'mentor-a' }),
      'write',
    );
    expect(writeResult).toEqual({ allowed: false, reason: 'insufficient-role' });
  });

  // 13. Personal — cross-user MemoryShare writer.
  it('allows both read and write via MemoryShare(writer)', async () => {
    const s = stateWithAliceSub();
    s.subscriptions.set('mentor-a:juno', ACTIVE_SUB);
    s.memoryShares.set('mem-personal-1:mentor-a', { role: 'writer' });
    expect(
      await run(s, personalMemory({ id: 'mem-personal-1' }), ctx({ callerUserId: 'mentor-a' }), 'read'),
    ).toEqual({ allowed: true });
    expect(
      await run(s, personalMemory({ id: 'mem-personal-1' }), ctx({ callerUserId: 'mentor-a' }), 'write'),
    ).toEqual({ allowed: true });
  });

  // 14. CRITICAL — FR-035 cross-user denial regression test.
  // Agent acts for user A reads user B's Memory. A is NOT a grantee on
  // B's Memory. Implicit Agent-write (Step 3b) does not fire because
  // `actingForUserId (A) !== memory.userId (B)`. Step 3c finds no
  // MemoryShare → no-share. This is the closure of the cross-mentor
  // leak from spec 008.
  it('denies Agent acting for user A reading user B Memory without explicit MemoryShare (FR-035)', async () => {
    const s = stateWithAliceSub();
    s.subscriptions.set('bob:juno', ACTIVE_SUB);
    s.appAgents.add('app-juno-mm:juno');
    s.appMembers.set('app-juno-mm:bob', { role: 'mentee' });
    // Memory is owned by bob; Agent claims to act for alice.
    const bobsMemory = personalMemory({ id: 'mem-bob-personal', userId: 'bob' });
    const result = await run(
      s,
      bobsMemory,
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice', // Agent claims to act for alice, but Memory is bob's
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'no-share' });
  });

  // 15. Group — non-member.
  it('denies group-class read when caller has no MemoryMember row', async () => {
    const result = await run(emptyState(), groupMemory(), ctx({ callerUserId: 'mallory' }));
    expect(result).toEqual({ allowed: false, reason: 'no-membership' });
  });

  // 034: a free-standing personal memory (no app/agent) is valid — the direct
  // owner is allowed; only `userId` (the owner) is required.
  it('allows the direct owner on a free-standing personal memory (null app/agent)', async () => {
    const result = await run(
      stateWithAliceSub(),
      personalMemory({ userMemoryOfAgentId: null, appId: null }),
      ctx({ callerUserId: 'alice' }),
    );
    expect(result).toEqual({ allowed: true });
  });

  // 034: a non-owner direct call on a personal memory falls through to the
  // MemoryShare path; with no share row it's denied `no-share`.
  it('denies a non-owner direct call on a personal memory with no share', async () => {
    const result = await run(
      stateWithAliceSub(),
      personalMemory({ appId: null, userId: 'mallory' }), // not the caller → no owner-bypass
      ctx({ callerUserId: 'alice' }),
    );
    expect(result).toEqual({ allowed: false, reason: 'no-share' });
  });

  // ─── Private-class tests (added 2026-05-24) ──────────────────────────
  //
  // Private is single-owner and not shareable by design — same scoping
  // shape as personal (App, Agent, User), same license gate, same
  // owner-bypass + Agent-on-behalf branch, but NO MemoryShare fallback.
  // The distinct `class-not-shareable` denial reason lets observability
  // tell "no share row found" (personal) apart from "share is impossible
  // by class invariant" (private).

  it('private: direct owner is allowed WITHOUT a subscription (license moved to agent-on-behalf)', async () => {
    const result = await run(emptyState(), privateMemory(), ctx({ callerUserId: 'alice' }));
    expect(result).toEqual({ allowed: true });
  });

  it('private: owner direct-call is allowed (owner-bypass mirror of personal)', async () => {
    const s = stateWithAliceSub();
    expect(await run(s, privateMemory({ userId: 'alice' }), ctx({ callerUserId: 'alice' }), 'read')).toEqual({
      allowed: true,
    });
    expect(await run(s, privateMemory({ userId: 'alice' }), ctx({ callerUserId: 'alice' }), 'write')).toEqual({
      allowed: true,
    });
  });

  it('private: non-owner direct-call is denied with class-not-shareable (no share path)', async () => {
    // mentor-a has a valid sub but is NOT the owner; private has no
    // MemoryShare path, so even adding a share row should not change the
    // result — the rejection reason names the class invariant.
    const s = stateWithAliceSub();
    s.subscriptions.set('mentor-a:juno', ACTIVE_SUB);
    s.memoryShares.set('mem-private-1:mentor-a', { role: 'writer' }); // would help personal
    const result = await run(s, privateMemory({ userId: 'alice' }), ctx({ callerUserId: 'mentor-a' }));
    expect(result).toEqual({ allowed: false, reason: 'class-not-shareable' });
  });

  it('private: Agent-mediated happy path allows when (App, Agent) match + AppAgent + AppMember present', async () => {
    const s = stateWithAliceSub();
    s.appAgents.add('app-juno-mm:juno');
    s.appMembers.set('app-juno-mm:alice', { role: 'mentee' });
    const result = await run(
      s,
      privateMemory(),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
      'write',
    );
    expect(result).toEqual({ allowed: true });
  });

  it('private: Agent-mediated denies when callingAppId mismatches Memory App', async () => {
    const s = stateWithAliceSub();
    s.appAgents.add('app-other:juno');
    s.appMembers.set('app-other:alice', { role: 'mentee' });
    const result = await run(
      s,
      privateMemory({ appId: 'app-juno-mm' }),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-other', // mismatched
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'class-not-shareable' });
  });

  it('private: Agent-mediated denies when AppAgent revocation check fails', async () => {
    const s = stateWithAliceSub();
    // No app_agents entry — Agent uninstalled / never installed in this App.
    s.appMembers.set('app-juno-mm:alice', { role: 'mentee' });
    const result = await run(
      s,
      privateMemory(),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'class-not-shareable' });
  });

  it('private: Agent-mediated denies when AppMember revocation check fails', async () => {
    const s = stateWithAliceSub();
    s.appAgents.add('app-juno-mm:juno');
    // No app_members entry for alice — principal has been removed from the App.
    const result = await run(
      s,
      privateMemory(),
      ctx({
        callerUserId: 'app-backend',
        callingAppId: 'app-juno-mm',
        callingAgentId: 'juno',
        actingForUserId: 'alice',
      }),
    );
    expect(result).toEqual({ allowed: false, reason: 'class-not-shareable' });
  });

  it('private: free-standing (null app/agent) — owner allowed, non-owner class-not-shareable', async () => {
    const s = stateWithAliceSub();
    // non-owner direct call on a free-standing private memory → no share path.
    const r1 = await run(
      s,
      privateMemory({ appId: null, userMemoryOfAgentId: null, userId: 'mallory' }),
      ctx({ callerUserId: 'alice' }),
    );
    expect(r1).toEqual({ allowed: false, reason: 'class-not-shareable' });
    // owner direct call on a free-standing private memory (no agent) → allowed.
    const r2 = await run(
      s,
      privateMemory({ appId: null, userMemoryOfAgentId: null }),
      ctx({ callerUserId: 'alice' }),
    );
    expect(r2).toEqual({ allowed: true });
  });

  // 16. Group — role enforcement (reader/writer/owner).
  it('enforces group-class roles: reader=read, writer=read+write, owner=read+write', async () => {
    const s = emptyState();
    s.memoryMembers.set('mem-group-1:u1', { role: 'reader' });
    s.memoryMembers.set('mem-group-1:u2', { role: 'writer' });
    s.memoryMembers.set('mem-group-1:u3', { role: 'owner' });

    // u1 reader
    expect(await run(s, groupMemory(), ctx({ callerUserId: 'u1' }), 'read')).toEqual({ allowed: true });
    expect(await run(s, groupMemory(), ctx({ callerUserId: 'u1' }), 'write')).toEqual({
      allowed: false,
      reason: 'insufficient-role',
    });

    // u2 writer
    expect(await run(s, groupMemory(), ctx({ callerUserId: 'u2' }), 'read')).toEqual({ allowed: true });
    expect(await run(s, groupMemory(), ctx({ callerUserId: 'u2' }), 'write')).toEqual({ allowed: true });

    // u3 owner
    expect(await run(s, groupMemory(), ctx({ callerUserId: 'u3' }), 'read')).toEqual({ allowed: true });
    expect(await run(s, groupMemory(), ctx({ callerUserId: 'u3' }), 'write')).toEqual({ allowed: true });
  });
});


describe('App-member delegation', () => {
  const delegate = () => ctx({ callingAppId: 'app-juno-mm', callingAgentId: 'second', actingForUserId: 'alice' });
  function licensed() {
    const s = emptyState();
    s.appAgents.add('app-juno-mm:second');
    s.appMembers.set('app-juno-mm:alice', { role: 'member' });
    s.subscriptions.set('alice:second', ACTIVE_SUB);
    return s;
  }
  for (const factory of [personalMemory, privateMemory]) {
    for (const op of ['read', 'write'] as const) {
      const label = `${factory().class} ${op}`;
      it(`${label}: a second installed Agent uses its own subscription`, async () => {
        expect(await run(licensed(), factory(), delegate(), op)).toEqual({ allowed: true });
      });
      it(`${label}: provenance does not require an old Agent subscription`, async () => {
        expect(await run(licensed(), factory({ userMemoryOfAgentId: null }), delegate(), op)).toEqual({ allowed: true });
      });
      it(`${label}: another App cannot delegate owner access`, async () => {
        const s = licensed();
        s.appAgents.add('other-app:second');
        s.appMembers.set('other-app:alice', { role: 'member' });
        expect((await run(s, factory(), { ...delegate(), callingAppId: 'other-app' }, op)).allowed).toBe(false);
      });
      it(`${label}: missing install and missing membership both refuse`, async () => {
        const s = licensed();
        s.appAgents.clear();
        expect((await run(s, factory(), delegate(), op)).allowed).toBe(false);
        s.appAgents.add('app-juno-mm:second');
        s.appMembers.clear();
        expect((await run(s, factory(), delegate(), op)).allowed).toBe(false);
      });
      it(`${label}: the calling Agent license must remain active`, async () => {
        for (const sub of [null, { ...ACTIVE_SUB, revokedAt: PAST }, { ...ACTIVE_SUB, expiresAt: PAST }]) {
          const s = licensed();
          s.subscriptions.set('alice:juno', ACTIVE_SUB);
          if (sub) s.subscriptions.set('alice:second', sub);
          else s.subscriptions.delete('alice:second');
          expect(await run(s, factory(), delegate(), op)).toEqual({ allowed: false, reason: 'no-subscription' });
        }
      });
      it(`${label}: free-standing ownership still grants only direct-owner access`, async () => {
        const mem = factory({ appId: null, userMemoryOfAgentId: null });
        expect((await run(licensed(), mem, delegate(), op)).allowed).toBe(false);
        expect(await run(emptyState(), mem, ctx(), op)).toEqual({ allowed: true });
      });
    }
  }
  it('licenses a cross-user personal share on the calling Agent, and never shares private', async () => {
    const s = licensed();
    s.memoryShares.set('mem-personal-1:bob', { role: 'writer' });
    s.subscriptions.set('bob:juno', ACTIVE_SUB);
    const c = ctx({ callerUserId: 'bob', actingForUserId: 'bob', callingAppId: 'app-juno-mm', callingAgentId: 'second' });
    expect(await run(s, personalMemory(), c, 'write')).toEqual({ allowed: false, reason: 'no-subscription' });
    s.subscriptions.set('bob:second', ACTIVE_SUB);
    expect(await run(s, personalMemory(), c, 'write')).toEqual({ allowed: true });
    expect((await run(s, privateMemory(), c, 'write')).allowed).toBe(false);
  });
});

describe('App-member delegation: refusal reasons and guards', () => {
  const delegate = (over: Partial<AuthContext> = {}) =>
    ctx({ callingAppId: 'app-juno-mm', callingAgentId: 'second', actingForUserId: 'alice', ...over });
  function licensed() {
    const s = emptyState();
    s.appAgents.add('app-juno-mm:second');
    s.appMembers.set('app-juno-mm:alice', { role: 'member' });
    s.subscriptions.set('alice:second', ACTIVE_SUB);
    return s;
  }
  // Every dependency call is recorded so a pin can say which ids were asked.
  function recording(s: FakeState) {
    const calls: unknown[][] = [];
    const deps = makeDeps(s);
    const wrapped: AuthDeps = {
      ...deps,
      getAgentSubscription: (u, a) => (calls.push(['subscription', u, a]), deps.getAgentSubscription(u, a)),
      getAppAgent: (p, a) => (calls.push(['appAgent', p, a]), deps.getAppAgent(p, a)),
      getAppMember: (p, u) => (calls.push(['appMember', p, u]), deps.getAppMember(p, u)),
    };
    return { deps: wrapped, calls };
  }
  const cases = [
    { factory: personalMemory, refusal: 'no-share' },
    { factory: privateMemory, refusal: 'class-not-shareable' },
  ] as const;

  for (const { factory, refusal } of cases) {
    for (const op of ['read', 'write'] as const) {
      const label = `${factory().class} ${op}`;

      it(`${label}: the same Agent from another App is refused`, async () => {
        const s = licensed();
        s.appAgents.add('other-app:second');
        s.appMembers.set('other-app:alice', { role: 'member' });
        const other = delegate({ callingAppId: 'other-app' });
        // A personal memory falls through to the share path, which asks for the
        // creating Agent's license first. A private memory has no share path.
        expect(await run(s, factory(), other, op)).toEqual({
          allowed: false,
          reason: factory().class === 'personal' ? 'no-subscription' : refusal,
        });
        s.subscriptions.set('alice:juno', ACTIVE_SUB);
        expect(await run(s, factory(), other, op)).toEqual({ allowed: false, reason: refusal });
      });

      it(`${label}: an Agent not installed is refused as ${refusal}`, async () => {
        const s = licensed();
        s.appAgents.clear();
        expect(await run(s, factory(), delegate(), op)).toEqual({ allowed: false, reason: refusal });
      });

      it(`${label}: a user who is no longer a member is refused as ${refusal}`, async () => {
        const s = licensed();
        s.appMembers.clear();
        expect(await run(s, factory(), delegate(), op)).toEqual({ allowed: false, reason: refusal });
      });

      for (const callingAgentId of [null, undefined]) {
        it(`${label}: no calling Agent (${callingAgentId}) is refused and no dependency is asked for it`, async () => {
          const { deps, calls } = recording(licensed());
          const result = await resolveMemoryAuthorization(deps, factory(), delegate({ callingAgentId }), op);
          expect(result.allowed).toBe(false);
          expect(calls.filter(([name]) => name === 'appAgent')).toEqual([]);
          expect(calls.filter((c) => c.includes(null) || c.includes(undefined))).toEqual([]);
        });
      }
    }
  }

  // A memory with no App and a call with no App must not match on null === null,
  // even against stores that would answer for a null key.
  for (const { factory, refusal } of cases) {
    it(`${factory().class}: a memory with no App is not reached by a call with no App`, async () => {
      const s = licensed();
      s.appAgents.add('null:second');
      s.appMembers.set('null:alice', { role: 'member' });
      const { deps, calls } = recording(s);
      const c = delegate({ callingAppId: null });
      expect(await resolveMemoryAuthorization(deps, factory({ appId: null, userMemoryOfAgentId: null }), c, 'read'))
        .toEqual({ allowed: false, reason: refusal });
      expect(calls).toEqual([]);
    });
  }

  it('personal: a headless run of an installed, licensed Agent is refused', async () => {
    const c = delegate({ callerUserId: 'app-backend', actingForUserId: null });
    expect((await run(licensed(), personalMemory(), c, 'read')).allowed).toBe(false);
  });

  // A headless run has no acting user (cor:agt:010:01).
  for (const op of ['read', 'write'] as const) {
    it(`private ${op}: a headless run of an installed, licensed Agent is refused`, async () => {
      const c = delegate({ callerUserId: 'app-backend', actingForUserId: null });
      expect(await run(licensed(), privateMemory(), c, op))
        .toEqual({ allowed: false, reason: 'class-not-shareable' });
    });
  }
});

describe('cross-user share through a calling Agent', () => {
  const grantee = (over: Partial<AuthContext> = {}) =>
    ctx({ callerUserId: 'bob', callingAppId: 'app-juno-mm', callingAgentId: 'second', ...over });
  function shared(role: 'reader' | 'writer' = 'writer') {
    const s = emptyState();
    s.appAgents.add('app-juno-mm:second');
    s.subscriptions.set('bob:second', ACTIVE_SUB);
    s.memoryShares.set('mem-personal-1:bob', { role });
    return s;
  }

  for (const op of ['read', 'write'] as const) {
    it(`${op}: the holder's subscription to the calling Agent licenses the share`, async () => {
      expect(await run(shared(), personalMemory(), grantee(), op)).toEqual({ allowed: true });
    });

    it(`${op}: the same holds when an App backend acts for the holder`, async () => {
      const c = grantee({ callerUserId: 'app-backend', actingForUserId: 'bob' });
      expect(await run(shared(), personalMemory(), c, op)).toEqual({ allowed: true });
    });

    it(`${op}: a memory with no creating Agent is licensed the same way`, async () => {
      const mem = personalMemory({ userMemoryOfAgentId: null });
      expect(await run(shared(), mem, grantee(), op)).toEqual({ allowed: true });
      const s = shared();
      s.subscriptions.clear();
      expect(await run(s, mem, grantee(), op)).toEqual({ allowed: false, reason: 'no-subscription' });
    });

    it(`${op}: the calling Agent license must be active; the creating Agent's does not stand in`, async () => {
      for (const sub of [null, { ...ACTIVE_SUB, revokedAt: PAST }, { ...ACTIVE_SUB, expiresAt: PAST }]) {
        const s = shared();
        s.subscriptions.set('bob:juno', ACTIVE_SUB);
        s.subscriptions.set('alice:second', ACTIVE_SUB); // the owner's license is not the holder's
        if (sub) s.subscriptions.set('bob:second', sub);
        else s.subscriptions.delete('bob:second');
        expect(await run(s, personalMemory(), grantee(), op)).toEqual({ allowed: false, reason: 'no-subscription' });
      }
    });

    it(`${op}: a calling Agent not installed in the memory's App is refused`, async () => {
      const s = shared();
      s.appAgents.clear();
      s.appAgents.add('other-app:second');
      expect(await run(s, personalMemory(), grantee(), op)).toEqual({ allowed: false, reason: 'no-share' });
    });

    it(`${op}: a call from another App, or from none, is refused`, async () => {
      const s = shared();
      s.appAgents.add('other-app:second');
      for (const callingAppId of ['other-app', null]) {
        expect(await run(s, personalMemory(), grantee({ callingAppId }), op))
          .toEqual({ allowed: false, reason: 'no-share' });
      }
    });

    it(`${op}: an eligible caller with no share is refused`, async () => {
      const s = shared();
      s.memoryShares.clear();
      expect(await run(s, personalMemory(), grantee(), op)).toEqual({ allowed: false, reason: 'no-share' });
    });
  }

  it('a reader share still does not permit write', async () => {
    expect(await run(shared('reader'), personalMemory(), grantee(), 'write'))
      .toEqual({ allowed: false, reason: 'insufficient-role' });
  });

  it('private stays unshareable for a licensed holder', async () => {
    const s = shared();
    s.memoryShares.set('mem-private-1:bob', { role: 'writer' });
    expect(await run(s, privateMemory(), grantee(), 'read'))
      .toEqual({ allowed: false, reason: 'class-not-shareable' });
  });

  // Open question, not decided here: must a share holder also be an AppMember of
  // the memory's App? No membership requirement is added or dropped.
  it('open question: a holder who is not an AppMember is admitted, and membership is not asked', async () => {
    const deps = makeDeps(shared());
    const asked: string[] = [];
    const recording: AuthDeps = {
      ...deps,
      getAppMember: (appId, userId) => (asked.push(userId), deps.getAppMember(appId, userId)),
    };
    expect(await resolveMemoryAuthorization(recording, personalMemory(), grantee(), 'read')).toEqual({ allowed: true });
    expect(asked).toEqual([]);
  });

  // Open question, not decided here: which subscription, if any, a share holder
  // needs with no calling Agent. The creating Agent's is still asked.
  for (const callingAgentId of [null, undefined]) {
    it(`open question: with no calling Agent (${callingAgentId}) the creating Agent's license is still asked`, async () => {
      const s = shared();
      const c = grantee({ callingAgentId });
      expect(await run(s, personalMemory(), c, 'read')).toEqual({ allowed: false, reason: 'no-subscription' });
      s.subscriptions.set('bob:juno', ACTIVE_SUB);
      expect(await run(s, personalMemory(), c, 'read')).toEqual({ allowed: true });
    });
  }

  it('a memory with no App keeps the creating-Agent rule, calling Agent or not', async () => {
    const s = shared();
    s.appAgents.clear();
    const c = grantee({ callingAppId: null });
    expect(await run(s, personalMemory({ appId: null, userMemoryOfAgentId: null }), c, 'write'))
      .toEqual({ allowed: true });
    expect(await run(s, personalMemory({ appId: null }), c, 'write'))
      .toEqual({ allowed: false, reason: 'no-subscription' });
  });
});
