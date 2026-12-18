import { defineConfig } from 'vitest/config';

// stock clients (curl, ssh-keyscan, nc, ftp) against the inbound test worker; plain node, since
// workerd cannot spawn processes
export default defineConfig({
	test: {
		include: ['test/stock/**/*.spec.ts'],
		globalSetup: ['test/inbound/global-setup.ts'],
		fileParallelism: false,
		testTimeout: 60000
	}
});
