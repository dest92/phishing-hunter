import { register } from 'node:module';
import { pathToFileURL } from 'node:url';

/**
 * Minimal ESM resolver hook for the test runner.
 *
 * The app is bundled by Next, which resolves extensionless relative imports
 * (`./env`) to `./env.ts`. Plain Node does not, so the tests register this hook
 * to do the same thing. It only ever appends `.ts`/`.tsx` to a relative
 * specifier — it does not touch bare package specifiers.
 */
register(
  new URL(
    `data:text/javascript,${encodeURIComponent(`
      import { existsSync } from 'node:fs';
      import { fileURLToPath } from 'node:url';

      export async function resolve(specifier, context, nextResolve) {
        if (specifier.startsWith('.') && !/\\.[a-z]+$/i.test(specifier)) {
          for (const extension of ['.ts', '.tsx']) {
            const candidate = new URL(specifier + extension, context.parentURL);
            if (existsSync(fileURLToPath(candidate))) {
              return { url: candidate.href, shortCircuit: true, format: 'module-typescript' };
            }
          }
        }
        return nextResolve(specifier, context);
      }
    `)}`,
  ),
  pathToFileURL('./'),
);
