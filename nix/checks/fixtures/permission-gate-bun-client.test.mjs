import { expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

test("client retains its authority socket until process exit", async () => {
  const root = mkdtempSync(join(tmpdir(), "agpg-test-"));
  const directory = join(root, "r");
  mkdirSync(directory, { mode: 0o700 });
  const socketPath = join(directory, "s");
  const endMarker = join(root, "socket-ended");
  const probe = join(root, "probe.mjs");
  // Observe explicit half-close separately from the kernel closing descriptors
  // on exit. Bun may emit local close without waiting for the peer's FIN.
  writeFileSync(probe, `
    import { Socket } from "node:net";
    import { writeFileSync } from "node:fs";
    const end = Socket.prototype.end;
    Socket.prototype.end = function (...args) {
      if (this !== process.stdout && this !== process.stderr) {
        writeFileSync(process.env.AGENTSH_TEST_SOCKET_END_MARKER, "ended\\n");
      }
      return end.apply(this, args);
    };
  `);
  let connection;
  // Deliberately do not reply to a FIN: the client must keep its authority
  // connection until process exit, not half-close it and await broker teardown.
  const server = createServer({ allowHalfOpen: true }, (socket) => {
    connection = socket;
    rmSync(directory, { recursive: true });
    socket.setEncoding("utf8");
    let buffer = "";
    socket.on("data", (chunk) => {
      buffer += chunk;
      for (;;) {
        const newline = buffer.indexOf("\n");
        if (newline < 0) {
          return;
        }
        const request = JSON.parse(buffer.slice(0, newline));
        buffer = buffer.slice(newline + 1);
        const response = request.type === "hello"
          ? { v: 1, type: "hello", service: "agentsh-permission-gate" }
          : { v: 1, type: "decision", id: request.id, decision: "allow" };
        socket.write(`${JSON.stringify(response)}\n`);
      }
    });
  });
  let child;
  let deadline;
  try {
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(socketPath, resolve);
    });
    child = Bun.spawn([
      process.execPath,
      "--preload", probe,
      fileURLToPath(new URL("./permission-gate-bun-client.mjs", import.meta.url)),
    ], {
      env: {
        ...process.env,
        AGENTSH_PERMISSION_GATE_SOCKET: socketPath,
        AGENTSH_TEST_SOCKET_END_MARKER: endMarker,
      },
      stdout: "pipe",
      stderr: "pipe",
    });
    const exitCode = await Promise.race([
      child.exited,
      new Promise((_, reject) => {
        deadline = setTimeout(() => reject(new Error("client waited for broker teardown")), 5000);
      }),
    ]);
    expect(await new Response(child.stderr).text()).toBe("");
    expect(exitCode).toBe(0);
    expect(await new Response(child.stdout).text()).toBe("permission-gate-bun-live-ok\n");
    expect(existsSync(endMarker)).toBe(false);
  } finally {
    clearTimeout(deadline);
    if (child) {
      child.kill();
      await child.exited;
    }
    connection?.destroy();
    await new Promise((resolve) => server.close(resolve));
    rmSync(root, { recursive: true, force: true });
  }
}, 10000);
