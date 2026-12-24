/**
 * Compile-Time Public-Surface Conformance Guard (`REQ-ISO-05`).
 *
 * Extracts the complete public instance property & method surface of upstream
 * stores (`SpannerStore`, and in Slice 1C `RegistryStore`) while stripping
 * TypeScript's nominal `private` class brand. If upstream adds, renames, or
 * re-types any public method or property on `SpannerStore`, `npm run build`
 * (`tsc`) fails here at compile time until `PostgresGraphStore` implements it.
 */

import type { SpannerStore } from '../../db/spanner-store';
import type { PostgresGraphStore } from './postgres-graph-store';

/**
 * Structural projection of all `public` instance members of `T`.
 * (`keyof T` in TypeScript automatically excludes `private` and `protected` members.)
 */
export type PublicSurface<T> = {
  [K in keyof T]: T[K];
};

type AssertTrue<T extends true> = T;
type IsAssignable<Actual, Expected> = [Actual] extends [Expected] ? true : false;
type MissingSurfaceKeys<Actual, Expected> = Exclude<keyof Expected, keyof Actual>;

export type PostgresGraphStoreSurfaceCheck = [
  AssertTrue<IsAssignable<PostgresGraphStore, PublicSurface<SpannerStore>>>,
  AssertTrue<
    MissingSurfaceKeys<PostgresGraphStore, PublicSurface<SpannerStore>> extends never
      ? true
      : false
  >,
];

export const POSTGRES_TYPE_CONFORMANCE_VERIFIED = true as const;
