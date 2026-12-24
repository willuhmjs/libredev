# Built-in workspace templates

## Immutable infrastructure names

The built-in templates use `data.libredev_workspace.me.id` for infrastructure
names. Workspace IDs are UUIDs, so the resulting `libredev-<workspace-uuid>`
names are DNS-safe and 45 characters long. Owner and workspace names remain
only in user-facing configuration and mutable metadata; they are not
infrastructure names or Kubernetes selectors.

For `kubernetes` and `cs-public`, PVCs, Deployments, and Services now use the
UUID-based name. Their pods carry only static or UUID-valued labels, and the
Deployment and Service select only `libredev.workspace-id`. Owner and workspace
names are top-level annotations, where Kubernetes does not impose the
63-character label-value limit.

For `docker-local`, the container uses the UUID-based name. Only the immutable
workspace-ID Docker label remains: the Docker provider marks container labels
as `ForceNew`, so owner and workspace names stay in control-plane/agent
metadata instead of immutable container configuration.

This prevents a workspace rename, owner rename, or prebuild claim from
replacing infrastructure merely because its human-readable name changed.

## Upgrading existing workspaces: manual migration required

**Changing these names does not rename or migrate existing physical resources.
The first update to a template version containing this change can replace the
Deployment, Service, PVC, or Docker container. A replacement PVC or container
starts with empty workspace data.** New workspaces need no migration.
Existing workspaces remain on their current template version until an operator
updates them.

No `moved` blocks are included. The Terraform resource addresses have not
changed, and a `moved` block only changes a resource address in state; it cannot
rename a Kubernetes object or Docker container or copy its data.

Use this runbook during a maintenance window, one workspace at a time:

1. **Inventory and back up before updating.** Record the workspace ID,
   namespace, old resource names, and new name
   `libredev-<lowercase-workspace-uuid>`. The old Kubernetes name was
   `libredev-<lowercase-owner>-<lowercase-workspace>`; the old Docker name kept
   the owner's original case. Export the workspace files and verify the backup
   is readable. For Kubernetes, also take a Longhorn snapshot or other
   volume-level backup so recovery does not depend on the old PVC surviving
   the update.

   For example, after substituting the recorded old pod and namespace:

   ```sh
   kubectl -n "<namespace>" exec "<old-pod>" -- \
     tar -C /home/coder/workspace -cf - . \
     > "<workspace-id>.workspace.before.tar"
   tar -tf "<workspace-id>.workspace.before.tar" > /dev/null
   ```

   For a running Docker workspace, substitute the recorded old container:

   ```sh
   docker cp "<old-container>":/tmp/workspace \
     "./<workspace-id>-workspace-backup"
   ```

   The Docker template stores workspace files in the container writable layer,
   not a Docker volume. Back up the old container before stopping, updating, or
   deleting it; an already-removed container cannot be backed up this way.

2. **Review and perform the update with downtime.** Inspect the provisioner
   plan where available and confirm that the expected replacements are
   understood. `libredev workspace update "<owner>/<workspace>"` submits a real
   update against the template's active version; it is not a dry run. Do not
   run it against the only copy of unbacked-up data. Expect the Kubernetes
   Deployment selector and object name changes to require a new Deployment,
   and expect the PVC and Service name changes to require replacements.

3. **Restore and validate before discarding backups.**

   - **Kubernetes:** confirm that the new UUID-named PVC exists and recognize
     that it is empty. Scale the new Deployment to zero, create a temporary
     restore pod that mounts that PVC at `/restore`, and extract the verified
     tar backup into `/restore`. For example:

     ```sh
     kubectl -n "<namespace>" scale deployment "<new-name>" --replicas=0
     # Create and wait for a temporary pod mounting the new PVC at /restore.
     kubectl -n "<namespace>" exec -i "<restore-pod>" -- \
       tar -C /restore -xf - < "<workspace-id>.workspace.before.tar"
     ```

     Verify file contents and UID/GID 1000 ownership, delete the temporary
     pod, and restore the Deployment's desired replica count:

     ```sh
     kubectl -n "<namespace>" scale deployment "<new-name>" --replicas=1
     ```

     If the update destroyed the old PVC, use the volume-level backup for
     rollback. Keep all backups until the restored workspace has passed
     validation; do not manually rename a PVC or edit Terraform state to make
     the migration appear complete.

   - **Docker:** confirm the new UUID-named container exists, restore the
     backup into `/tmp/workspace`, and correct file ownership if necessary:

     ```sh
     docker cp "./<workspace-id>-workspace-backup/." \
       "<new-container>":/tmp/workspace/
     ```

     Validate the editor, agent, terminal, and workspace files before removing
     the backup or old container artifacts.

4. **Verify the invariant on a disposable workspace.** After migration, test a
   workspace rename and a prebuild claim. The UUID-based infrastructure name
   and Kubernetes `libredev.workspace-id` selector must remain unchanged, and
   the PVC must not be replaced. Human-readable annotations and
   control-plane/agent metadata may change. Other mutable template inputs can
   still cause their own updates or replacements and are outside this naming
   fix.
