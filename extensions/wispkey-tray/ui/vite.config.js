import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";
import { viteSingleFile } from "vite-plugin-singlefile";

export default defineConfig({
  plugins: [
    svelte(),
    {
      name: "escape-class-whitespace",
      // Rolldown emits Svelte's class separator table with a literal tab
      // before a newline. Preserve both characters in the checked-in script.
      generateBundle(_, bundle) {
        for (const chunk of Object.values(bundle)) {
          if (chunk.type === "chunk") {
            chunk.code = chunk.code.replaceAll("[...` \t\n", "[...` \\t\\n");
          }
        }
      },
    },
    viteSingleFile(),
  ],
  base: "./",
  build: {
    // Preserve Vite 6's compile targets for native webviews. Vite 8's newer
    // defaults must not silently raise the embedded UI's platform baseline.
    target: ["chrome87", "edge88", "firefox78", "safari14"],
    outDir: "../ui-dist",
    emptyOutDir: true,
  },
});
