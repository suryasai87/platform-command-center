import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { env, meFixture, renderWithApp, stubFetch } from "../../test/render";
import Compliance from "./Compliance";
import { compliance } from "./testFixtures";

describe("Compliance", () => {
  it("renders the summary, the framework × status matrix and the controls table; filters and opens a control", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/security/compliance": env(compliance()) });
    renderWithApp(<Compliance />);
    expect(await screen.findByTestId("summary-fail")).toHaveTextContent("1");
    expect(screen.getAllByTestId("matrix-cell")).toHaveLength(16);
    const table = screen.getByTestId("controls-table");
    expect(within(table).getAllByTestId("data-row")).toHaveLength(4);
    expect(within(table).getAllByTestId("data-row")[0]).toHaveTextContent("fail");
    fireEvent.click(screen.getByRole("radio", { name: "HIPAA" }));
    await waitFor(() => expect(within(table).getAllByTestId("data-row")).toHaveLength(1));
    fireEvent.click(within(table).getAllByTestId("data-row")[0]);
    const drawer = await screen.findByTestId("control-drawer");
    expect(drawer).toHaveTextContent("IdP logs not integrated");
    expect(screen.getByTestId("table-export")).toBeEnabled();
  });

  it("links failing controls to their findings", async () => {
    stubFetch({ "/api/me": meFixture(), "/api/security/compliance": env(compliance()) });
    renderWithApp(<Compliance />);
    const table = await screen.findByTestId("controls-table");
    fireEvent.click(within(table).getAllByTestId("data-row")[0]);
    expect(await screen.findByRole("link", { name: "f1a2b3c4d5" })).toHaveAttribute("href", "/security/findings/f1a2b3c4d5");
  });

  it("not available yet / error", async () => {
    stubFetch({ "/api/me": meFixture() });
    renderWithApp(<Compliance />);
    expect(await screen.findByText("Compliance controls: not available yet")).toBeInTheDocument();
  });
});
