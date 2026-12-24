/**
 * Compile-Time Public-Surface Conformance Guard (`REQ-ISO-05`).
 *
 * Enforces 100% structural, parameter-tuple-arity, optionality, contravariant
 * parameter, covariant return, and raw-overload parity between upstream stores
 * (`SpannerStore`, and in Slice 1C `RegistryStore`) and PostgreSQL stores.
 *
 * Why mutual function assignability alone is insufficient in TypeScript:
 *   `[(a?: number) => void] extends [() => void]` and `[() => void] extends [(a?: number) => void]`
 *   are BOTH `true` in TypeScript, which would silently permit dropping a
 *   trailing optional parameter (`opts?`) or adding an extra optional parameter.
 *   Checking mutual `Parameters<...>` tuple assignability + tuple `'length'`
 *   unions + mutual `ReturnType<...>` + raw member assignability catches
 *   optional-parameter drift, required-vs-optional flips, and overload drift at
 *   `npm run build` (`tsc`) time.
 */

import type { SpannerStore } from '../../db/spanner-store';
import type { JobLedger } from '../../registry/job-ledger';
import type { RegistryStore } from '../../registry/registry-store';
import type { PostgresGraphStore } from './postgres-graph-store';
import type { PostgresJobLedger } from './postgres-job-ledger';
import type { PostgresRegistryStore } from './postgres-registry-store';

/**
 * Structural projection of all `public` instance members of `T` with methods
 * rewritten to function-valued properties so `strictFunctionTypes` enforces
 * contravariant parameter checking instead of bivariant method syntax.
 */
export type PublicSurface<T> = {
  [K in keyof T]: T[K] extends (...args: infer A) => infer R ? (...args: A) => R : T[K];
};

type AssertTrue<T extends true> = T;
type AssertFalse<T extends false> = T;
type IsAssignable<Actual, Expected> = [Actual] extends [Expected] ? true : false;
type MissingSurfaceKeys<Actual, Expected> = Exclude<keyof Expected, keyof Actual>;

type ExactFnSignatureParity<ActualFn, ExpectedFn> = ActualFn extends (
  ...args: infer AA
) => infer AR
  ? ExpectedFn extends (...args: infer EA) => infer ER
    ? [AA] extends [EA]
      ? [EA] extends [AA]
        ? [AA['length']] extends [EA['length']]
          ? [EA['length']] extends [AA['length']]
            ? [AR] extends [ER]
              ? [ER] extends [AR]
                ? true
                : false
              : false
            : false
          : false
        : false
      : false
    : false
  : true;

/**
 * Per-member bidirectional check across every public key of `Expected`:
 *   1. Raw `Actual[K]` <-> `Expected[K]` mutual assignability (preserves multi-overload checks).
 *   2. Strict function-property `PublicSurface<Actual>[K]` <-> `PublicSurface<Expected>[K]` assignability.
 *   3. Exact `Parameters<...>` tuple & `'length'` union equality + `ReturnType<...>` equality
 *      (catches dropped or extra optional parameters and optional-vs-required flips).
 */
export type ExactMemberParity<Actual, Expected> = {
  [K in keyof Expected]: K extends keyof Actual
    ? [Actual[K]] extends [Expected[K]]
      ? [Expected[K]] extends [Actual[K]]
        ? [PublicSurface<Actual>[K]] extends [PublicSurface<Expected>[K]]
          ? [PublicSurface<Expected>[K]] extends [PublicSurface<Actual>[K]]
            ? ExactFnSignatureParity<Actual[K], Expected[K]> extends true
              ? true
              : { readonly key: K; readonly error: 'parameter_tuple_or_optional_arity_mismatch' }
            : { readonly key: K; readonly error: 'expected_not_assignable_to_actual' }
          : { readonly key: K; readonly error: 'actual_not_assignable_to_expected' }
        : { readonly key: K; readonly error: 'raw_expected_not_assignable_to_actual' }
      : { readonly key: K; readonly error: 'raw_actual_not_assignable_to_expected' }
    : { readonly key: K; readonly error: 'missing_key' };
}[keyof Expected];

// Self-tests proving `ExactMemberParity` rejects optional-parameter arity & optionality drift:
type _GuardSelfTests = [
  AssertTrue<ExactMemberParity<{ f(a: string, b?: number): Promise<boolean> }, { f(a: string, b?: number): Promise<boolean> }> extends true ? true : false>,
  AssertFalse<ExactMemberParity<{ f(a: string): Promise<boolean> }, { f(a: string, b?: number): Promise<boolean> }> extends true ? true : false>,
  AssertFalse<ExactMemberParity<{ f(a: string, b?: number): Promise<boolean> }, { f(a: string): Promise<boolean> }> extends true ? true : false>,
  AssertFalse<ExactMemberParity<{ f(a: string, b: number | undefined): Promise<boolean> }, { f(a: string, b?: number): Promise<boolean> }> extends true ? true : false>,
];
export type { _GuardSelfTests };

export type PostgresGraphStoreSurfaceCheck = [
  AssertTrue<IsAssignable<PublicSurface<PostgresGraphStore>, PublicSurface<SpannerStore>>>,
  AssertTrue<
    MissingSurfaceKeys<PostgresGraphStore, PublicSurface<SpannerStore>> extends never
      ? true
      : false
  >,
  AssertTrue<ExactMemberParity<PostgresGraphStore, SpannerStore> extends true ? true : false>,
];

export type PostgresRegistryStoreSurfaceCheck = [
  AssertTrue<IsAssignable<PublicSurface<PostgresRegistryStore>, PublicSurface<RegistryStore>>>,
  AssertTrue<
    MissingSurfaceKeys<PostgresRegistryStore, PublicSurface<RegistryStore>> extends never
      ? true
      : false
  >,
  AssertTrue<ExactMemberParity<PostgresRegistryStore, RegistryStore> extends true ? true : false>,
];

export type PostgresJobLedgerSurfaceCheck = [
  AssertTrue<IsAssignable<PublicSurface<PostgresJobLedger>, PublicSurface<JobLedger>>>,
  AssertTrue<
    MissingSurfaceKeys<PostgresJobLedger, PublicSurface<JobLedger>> extends never ? true : false
  >,
  AssertTrue<ExactMemberParity<PostgresJobLedger, JobLedger> extends true ? true : false>,
];

export const POSTGRES_TYPE_CONFORMANCE_VERIFIED = true as const;
