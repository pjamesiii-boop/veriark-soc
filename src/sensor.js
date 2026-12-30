// Response sensors perform the real-world containment action. They are VENDOR-NEUTRAL by design:
// Veriark procures/OEMs whatever EDR/SASE/firewall a given client runs — the SOC capability does
// not assume a vendor. A Sensor exposes:
//   vendor()                 -> string
//   contain(ctx, target)     -> { vendor, action, target, vendorRef }   (the executed response)
// Consequence classification is NOT the sensor's call — the SOC engine decides what requires a
// human gate (so a sensor can never downgrade a consequential action to auto).

// MockSensor records what it was asked to do and returns a synthetic reference — no real system
// is touched. Use for local demos and tests, and as the shape a real connector implements.
export class MockSensor {
  calls = [];
  vendor() { return "mock-sensor"; }
  async contain(_ctx, target) {
    this.calls.push(`contain:${target}`);
    return { vendor: this.vendor(), action: "contain", target, vendorRef: `mock-ref-${target}` };
  }
  // act performs an arbitrary response action (a playbook step) against a target. Same return shape as
  // contain; the engine — never the sensor — decides which actions are consequential and need a gate.
  async act(_ctx, { action, target }) {
    this.calls.push(`${action}:${target}`);
    return { vendor: this.vendor(), action, target, vendorRef: `mock-ref-${action}-${target}` };
  }
}

// ProcuredSensor is the real-connector placeholder. It stays inert until Veriark wires the
// client's actual tool + credentials — it never silently no-ops against a live environment.
export class ProcuredSensor {
  #cfg;
  constructor(cfg = {}) { this.#cfg = cfg; }
  vendor() { return this.#cfg.vendor ?? "procured-sensor"; }
  async contain() {
    throw new Error(
      "ProcuredSensor: not configured — wire the client's actual response tool + credentials before use"
    );
  }
  async act() {
    throw new Error(
      "ProcuredSensor: not configured — wire the client's actual response tool + credentials before use"
    );
  }
}
