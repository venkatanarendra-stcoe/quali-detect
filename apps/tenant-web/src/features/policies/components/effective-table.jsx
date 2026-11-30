import { TriangleAlert } from "lucide-react";
import { Fragment } from "react";
import { formatValue } from "../services/policy-mapper.js";
import { NotAvailableYet, NotEnforcedBadge, NotEnforcedLine, SourceBadge } from "./policy-bits.jsx";
import { RoleCombinationDisclosure } from "./role-combination-panel.jsx";

const dash = <span className="text-muted-foreground">-</span>;

/** One layer's stored value; `null` means that layer says nothing. */
const layer = (row, value) =>
  value === null || value === undefined || (Array.isArray(value) && value.length === 0)
    ? dash
    : formatValue(row, value);

/**
 * The effective policy table (T-61): per field the effective value, which layer it came from and the layers' own values, exactly as
 * `GET /policies/effective` reports them. The screen never works out which value wins. Fields the platform cannot honour yet are listed,
 * never hidden, with the plain reason.
 * @param {{ view: ReturnType<typeof import("../services/policy-mapper.js").toEffectiveView>, showWorkspace?: boolean }} props
 */
export function EffectiveTable({ view, showWorkspace = false }) {
  const rows = [...view.rows, ...view.reserved];
  const grouped = view.domain === "access";
  const columns = showWorkspace ? 6 : 5;
  return (
    <div className="overflow-x-auto rounded-md border border-border">
      <table className="w-full min-w-[46rem] border-collapse text-left text-sm">
        <caption className="sr-only">
          {grouped
            ? "The effective Access policy, one row per setting, under headings"
            : "The effective Approval and segregation-of-duties policy, one row per setting"}
        </caption>
        <thead className="bg-card text-xs text-muted-foreground">
          <tr>
            <th scope="col" className="px-3 py-2 font-medium">
              Setting
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              In effect
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              Comes from
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              Platform floor
            </th>
            <th scope="col" className="px-3 py-2 font-medium">
              Organization
            </th>
            {showWorkspace ? (
              <th scope="col" className="px-3 py-2 font-medium">
                Workspace
              </th>
            ) : null}
          </tr>
        </thead>
        <tbody className="divide-y divide-border">
          {rows.map((row, index) => {
            const unavailable = row.reserved || row.supported === false;
            const notEnforced = !unavailable && row.enforced === false;
            const heading = grouped && row.group !== rows[index - 1]?.group ? row.group : null;
            return (
              <Fragment key={row.field}>
                {heading ? (
                  <tr key={`group-${heading}`} className="bg-secondary" data-group={heading}>
                    <th
                      scope="colgroup"
                      colSpan={columns}
                      className="px-3 py-1.5 text-xs font-medium uppercase tracking-wide text-muted-foreground"
                    >
                      {heading}
                    </th>
                  </tr>
                ) : null}
                <tr data-field={row.field} data-not-enforced={notEnforced ? "true" : undefined}>
                  <th scope="row" className="max-w-80 px-3 py-2 align-top font-normal">
                    <span className="flex flex-wrap items-center gap-x-2 gap-y-1 font-medium">
                      {row.label}
                      {notEnforced ? <NotEnforcedBadge /> : null}
                    </span>
                    <span className="block text-xs text-muted-foreground">{row.help}</span>
                    {notEnforced ? (
                      <span className="mt-1 block">
                        <NotEnforcedLine copy={row.notEnforcedCopy} />
                      </span>
                    ) : null}
                    {row.clamped ? (
                      <span className="mt-1 flex items-start gap-1 text-xs text-status-warning">
                        <TriangleAlert aria-hidden="true" className="mt-0.5 size-3 shrink-0" />
                        <span>
                          A stored value was weaker than the platform allows and is not applied.
                        </span>
                      </span>
                    ) : null}
                    {notEnforced && row.note && row.note !== row.notEnforcedCopy ? (
                      <span className="mt-1 block text-xs text-muted-foreground">{row.note}</span>
                    ) : null}
                    {row.field === "forbidReviewApproveRoleCombination" &&
                    row.effective === true &&
                    !unavailable ? (
                      <>
                        {row.note ? (
                          <span className="mt-1 block text-xs text-muted-foreground">
                            {row.note}
                          </span>
                        ) : null}
                        <RoleCombinationDisclosure />
                      </>
                    ) : null}
                  </th>
                  {unavailable ? (
                    <td className="px-3 py-2 align-top" colSpan={showWorkspace ? 5 : 4}>
                      <NotAvailableYet reason={row.note} />
                    </td>
                  ) : (
                    <>
                      <td className="px-3 py-2 align-top font-medium tabular-nums">
                        {formatValue(row, row.effective)}
                      </td>
                      <td className="px-3 py-2 align-top">
                        <SourceBadge source={row.source} />
                      </td>
                      <td className="px-3 py-2 align-top tabular-nums text-muted-foreground">
                        {formatValue(row, row.floor)}
                      </td>
                      <td className="px-3 py-2 align-top tabular-nums text-muted-foreground">
                        {layer(row, row.tenant)}
                      </td>
                      {showWorkspace ? (
                        <td className="px-3 py-2 align-top tabular-nums text-muted-foreground">
                          {layer(row, row.workspace)}
                        </td>
                      ) : null}
                    </>
                  )}
                </tr>
              </Fragment>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
