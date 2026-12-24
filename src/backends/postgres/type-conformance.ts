/**
 * Compile-Time Public-Surface Conformance Guard (`REQ-ISO-05`).
 *
 * Converts every public method on upstream stores (`SpannerStore`, and in Slice 1C
 * `RegistryStore`) into a strict function-valued property (`(...args: A) => R`)
 * rather than TypeScript's bivariant method shorthand, and enforces mutual
 * bidirectional parameter/return type conformance across every member. If
 * upstream adds, renames, or re-types any public method or property (including
 * optional parameters, narrower/wider parameter types, or return shapes),
 * `npm run build` (`tsc`) fails here at compile time.
 */

import type { SpannerStore } from '../../db/spanner-store';
import type { PostgresGraphStore } from './postgres-graph-store';

/**
 * Structural projection of all `public` instance members of `T` with methods
 * rewritten to function-valued properties so `strictFunctionTypes` enforces
 * contravariant parameter checking instead of bivariant method syntax.
 */
export type PublicSurface<T> = {
  [K in keyof T]: T[K] extends (...args: infer A) => infer R ? (...args: A) => R : T[K];
};

type AssertTrue<T extends true> = T;
type IsAssignable<Actual, Expected> = [Actual] extends [Expected] ? true : false;
type MissingSurfaceKeys<Actual, Expected> = Exclude<keyof Expected, keyof Actual>;

/**
 * Per-member bidirectional check across every public key of `Expected`:
 *   1. `PublicSurface<Actual>[K]` extends `PublicSurface<Expected>[K]`
 *      (rejects extra required params, narrowed param types, or widened return types).
 *   2. `PublicSurface<Expected>[K]` extends `PublicSurface<Actual>[K]`
 *      (rejects widened param types or narrowed return types).
 */
export type ExactMemberParity<Actual, Expected> = {
  [K in keyof Expected]: [PublicSurface<Actual>[K & keyof Actual]] extends [
    PublicSurface<Expected>[K],
  ]
    ? [PublicSurface<Expected>[K]] extends [PublicSurface<Actual>[K & keyof Actual]]
      ? true
      : { readonly key: K; readonly error: 'expected_not_assignable_to_actual' }
    : { readonly key: K; readonly error: 'actual_not_assignable_to_expected' };
}[keyof Expected];

export type PostgresGraphStoreSurfaceCheck = [
  AssertTrue<IsAssignable<PublicSurface<PostgresGraphStore>, PublicSurface<SpannerStore>>>,
  AssertTrue<
    MissingSurfaceKeys<PostgresGraphStore, PublicSurface<SpannerStore>> extends never
      ? true
      : false
  >,
  AssertTrue<ExactMemberParity<PostgresGraphStore, SpannerStore> extends true ? true : false>,
];

export const POSTGRES_TYPE_CONFORMANCE_VERIFIED = true as const;
