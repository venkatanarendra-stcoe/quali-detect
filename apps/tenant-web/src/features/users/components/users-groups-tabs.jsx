import { NavLink } from "react-router";
import { cn } from "@/lib/cn.js";
import { useCan } from "@/features/authorization/hooks/use-permissions.js";

const link =
  "-mb-px border-b-2 px-3 py-2 text-sm font-medium outline-none focus-visible:ring-2 focus-visible:ring-ring";

/** The Users and Groups tabs of T-09 / T-12 as navigation (each is its own route). The Groups tab needs `group.view`. */
export function UsersGroupsTabs() {
  const can = useCan();
  return (
    <nav aria-label="Users and groups" className="mb-4 flex gap-1 border-b border-border">
      <NavLink
        to="/users"
        end={false}
        className={({ isActive }) =>
          cn(
            link,
            isActive
              ? "border-foreground text-foreground"
              : "border-transparent text-muted-foreground hover:text-foreground",
          )
        }
      >
        Users
      </NavLink>
      {can("group.view") ? (
        <NavLink
          to="/groups"
          className={({ isActive }) =>
            cn(
              link,
              isActive
                ? "border-foreground text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground",
            )
          }
        >
          Groups
        </NavLink>
      ) : null}
    </nav>
  );
}
