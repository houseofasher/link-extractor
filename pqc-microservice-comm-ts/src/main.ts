import { PQCServerService } from './pqc_server_service';
import { PQCClientService } from './pqc_client_service';

async function runPQC_MicroserviceDemo() {
    console.log("--- PQC-Secured Microservice Communication Demo (TypeScript) ---");
    console.log("Demonstrates quantum-resistant key exchange (Kyber) and mutual authentication (Dilithium) ");
    console.log("for Top Secret / SCI data within an Air-Gapped Network.\n");

    const serverPort = 8443;

    const serverService = new PQCServerService(serverPort);
    serverService.start();

    await new Promise(resolve => setTimeout(resolve, 1000));

    const clientService = new PQCClientService('localhost', serverPort);
    await clientService.connect();

    console.log("\n[DEMO] Waiting for PQC handshake to complete...");
    try {
        await clientService.waitForHandshake();
        console.log("\n[DEMO] PQC Handshake successful. Secure channel is ready for application data.");

        const secretMessage = "Access to Project Nightingale data requires Level 5 clearance. Quantum-resistant encryption validated.";
        await clientService.sendEncryptedMessage(secretMessage);

        await new Promise(resolve => setTimeout(resolve, 2000));

    } catch (error) {
        console.error(`\n[DEMO] PQC Handshake failed: ${error instanceof Error ? error.message : String(error)}`);
    } finally {
        console.log("\n[DEMO] Disconnecting client.");
        clientService.disconnect();
    }
}

runPQC_MicroserviceDemo();
