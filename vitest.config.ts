/**
 * Copyright 2026 Google LLC
 *
 * Use of this source code is governed by an MIT-style
 * license that can be found in the LICENSE file or at
 * https://opensource.org/licenses/MIT.
 */

import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globals: true,
    environment: 'node',
    include: ['__tests__/**/*.test.ts'],
    hookTimeout: 180000,
    globalSetup: ['./__tests__/helpers/vitest-global-setup.ts'],
    setupFiles: ['./__tests__/helpers/vitest-setup-hermetic-xdg.ts'],
    coverage: {
      provider: 'v8',
      reporter: ['text'],
      include: [
        'src/db/connection-profile.ts',
        'src/db/spanner-client.ts',
        'src/setup/omni.ts',
        'src/backends/postgres/**/*.ts',
        'src/setup/postgres.ts',
      ],
      thresholds: {
        perFile: true,
        lines: 90,
        functions: 90,
        branches: 85,
      },
    },
  },
});
