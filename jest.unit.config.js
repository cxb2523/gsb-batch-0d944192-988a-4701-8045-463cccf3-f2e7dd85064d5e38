module.exports = {
  // Fast, browser-free test runner for unit tests and the in-process
  // integration tests added for the unified access chain. The default
  // jest.config.js keeps the jest-puppeteer end-to-end suite (which needs a
  // downloaded Chromium and a built server on port 3000).
  moduleFileExtensions: ['js', 'ts'],
  testEnvironment: 'node',
  transform: {
    '^.+\\.(t|j)s$': 'ts-jest',
  },
  testRegex: [
    'tests/unit/.*\\.(test|spec)\\.ts$',
    'tests/integration/access-chain\\.test\\.ts$',
  ],
  testPathIgnorePatterns: ['<rootDir>/node_modules/', '<rootDir>/dist/'],
  verbose: true,
  bail: 0,
  maxConcurrency: 1,
  forceExit: true,
  reporters: ['default'],
}
