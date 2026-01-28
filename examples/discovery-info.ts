/**
 * Example: Saturn Service Discovery Info
 * 
 * Shows detailed information about discovered Saturn services
 * without making any chat requests.
 * 
 * Prerequisites:
 * 1. Start the mock server: npm run mock
 * 2. Run this example: tsx examples/discovery-info.ts
 */

import { createSaturn } from '../src/index.js';

async function main() {
  console.log('🔍 Saturn Service Discovery');
  console.log('===========================\n');

  const provider = createSaturn({ discoveryTimeout: 3000 });
  const discovery = provider.getDiscovery();

  console.log('Searching for Saturn services on the local network...');
  await new Promise(resolve => setTimeout(resolve, 3000));

  const services = discovery.getAllServices();

  if (services.length === 0) {
    console.log('\n❌ No Saturn services found.');
    console.log('   Start a server with: npm run mock\n');
    provider.destroy();
    return;
  }

  console.log(`\n✅ Found ${services.length} service(s):\n`);

  for (const service of services) {
    console.log('┌─────────────────────────────────────────');
    console.log(`│ Service: ${service.name}`);
    console.log('├─────────────────────────────────────────');
    console.log(`│ Endpoint:     ${service.endpoint}`);
    console.log(`│ Host:         ${service.host}:${service.port}`);
    console.log(`│ Priority:     ${service.priority} (lower = preferred)`);
    console.log(`│ Auth Type:    ${service.authType}`);
    console.log(`│ Cost Tier:    ${service.cost}`);
    console.log(`│ Capabilities: ${service.capabilities.join(', ') || 'none'}`);
    console.log(`│ Ephemeral Key: ${service.ephemeralKey ? service.ephemeralKey.slice(0, 20) + '...' : 'none'}`);
    console.log('│');

    // Fetch models if not already fetched
    if (service.models.length === 0) {
      console.log('│ Fetching models...');
      const endpoints = await discovery.getEndpointsForModel('__dummy__');
      // This triggers model fetching
    }

    console.log(`│ Models:       ${service.models.join(', ') || '(none)'}`);
    console.log('└─────────────────────────────────────────\n');
  }

  // Show which services have which models
  console.log('Model Availability:');
  console.log('─'.repeat(50));

  const allModels = new Set<string>();
  for (const service of services) {
    service.models.forEach(m => allModels.add(m));
  }

  if (allModels.size === 0) {
    console.log('No models discovered\n');
  } else {
    for (const model of allModels) {
      const servicesWithModel = services.filter(s => s.models.includes(model));
      console.log(`\n${model}:`);
      servicesWithModel
        .sort((a, b) => a.priority - b.priority)
        .forEach(s => {
          console.log(`  ${s.priority}. ${s.name} (${s.endpoint})`);
        });
    }
    console.log('');
  }

  provider.destroy();
}

main().catch(error => {
  console.error('Error:', error);
  process.exit(1);
});
