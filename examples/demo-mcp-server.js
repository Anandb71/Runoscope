const readline = require("node:readline");

const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
  terminal: false,
});

rl.on("line", (line) => {
  let request;
  try {
    request = JSON.parse(line);
  } catch {
    console.log(JSON.stringify({
      jsonrpc: "2.0",
      error: { code: -32700, message: "Parse error" },
      id: null,
    }));
    return;
  }

  if (request.method === "tools/list") {
    console.log(JSON.stringify({
      jsonrpc: "2.0",
      id: request.id,
      result: {
        tools: [
          {
            name: "demo.echo",
            description: "Echoes text for Runoscope MCP proxy demos.",
            inputSchema: {
              type: "object",
              properties: { text: { type: "string" } },
              required: ["text"],
            },
          },
        ],
      },
    }));
    return;
  }

  console.log(JSON.stringify({
    jsonrpc: "2.0",
    id: request.id,
    result: { ok: true, method: request.method },
  }));
});
