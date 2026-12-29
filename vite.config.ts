import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('/node_modules/@noble/post-quantum/')) return 'post-quantum';
          if (id.includes('/node_modules/pdf-lib/')) return 'pdf';
          if (id.includes('/node_modules/react/')) return 'react';
        },
      },
    },
  },
  test: {
    environment: 'node',
    include: ['src/**/*.test.ts'],
  },
});
