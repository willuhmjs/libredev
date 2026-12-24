<script lang="ts">
	import { useQueryClient } from '@tanstack/svelte-query';
	import {
		updateNotificationTemplateMethod,
		type NotificationTemplate,
	} from '$lib/api/notifications';
	import { notificationKeys } from '$lib/api/queries/notifications';
	import {
		groupNotificationTemplates,
		notificationMethodLabel,
		notificationMethodOptions,
		notificationTemplateMethod,
		unconfiguredNotificationMethods,
	} from '$lib/notification-settings';

	let {
		templates,
		availableMethods = ['inbox', 'smtp', 'webhook'],
		configuredMethods = undefined,
		defaultMethod = 'inbox',
		canEdit = false,
	}: {
		templates: readonly NotificationTemplate[];
		availableMethods?: readonly string[];
		/** Undefined while deployment config is loading; no warning is shown then. */
		configuredMethods?: readonly string[];
		defaultMethod?: string;
		canEdit?: boolean;
	} = $props();

	const queryClient = useQueryClient();
	let saving = $state<string | null>(null);
	let saved = $state<'updated' | 'unchanged' | null>(null);
	let error = $state<string | null>(null);

	const groups = $derived(groupNotificationTemplates(templates));
	const options = $derived(notificationMethodOptions(availableMethods));
	const warnings = $derived(
		unconfiguredNotificationMethods(templates, configuredMethods, defaultMethod)
	);

	function currentMethod(template: NotificationTemplate): string {
		return notificationTemplateMethod(template, defaultMethod);
	}

	function optionsFor(template: NotificationTemplate): string[] {
		const current = currentMethod(template);
		return options.includes(current) ? options : [current, ...options];
	}

	async function changeMethod(template: NotificationTemplate, event: Event): Promise<void> {
		const method = (event.currentTarget as HTMLSelectElement).value;
		if (!canEdit || saving !== null || method === currentMethod(template)) return;

		saving = template.id;
		saved = null;
		error = null;
		try {
			const updated = await updateNotificationTemplateMethod(template.id, method);
			if (updated) {
				queryClient.setQueryData<NotificationTemplate[]>(notificationKeys.templates, (current) =>
					current?.map((item) => (item.id === template.id ? updated : item))
				);
			}
			await queryClient.invalidateQueries({ queryKey: notificationKeys.templates });
			saved = updated ? 'updated' : 'unchanged';
		} catch (cause) {
			error =
				cause instanceof Error && cause.message
					? cause.message
					: 'Could not update the notification method.';
		} finally {
			saving = null;
		}
	}
</script>

{#if warnings.length > 0}
	<div class="mb-4 rounded-md border border-[var(--ld-warning)] p-3 text-sm" role="alert">
		{#each warnings as method (method)}
			<p>
				{notificationMethodLabel(method)} notifications are enabled, but {notificationMethodLabel(
					method
				)} is not configured for this deployment.
			</p>
		{/each}
	</div>
{/if}

<div class="flex flex-col gap-4">
	{#each groups as group (group.group)}
		<article class="border-line overflow-hidden rounded-md border">
			<header class="bg-surface border-line border-b px-4 py-3 text-sm font-medium">
				{group.group}
			</header>
			{#each group.templates as template (template.id)}
				<div
					data-testid="notification-template-row"
					class="flex flex-wrap items-center justify-between gap-3 px-4 py-3"
				>
					<span class="text-content text-sm">{template.name}</span>
					<div class="flex items-center gap-2">
						<select
							aria-label={`Notification method for ${template.name}`}
							class="border-line bg-surface text-content h-9 rounded-md border px-3 text-sm disabled:opacity-60"
							value={currentMethod(template)}
							disabled={!canEdit || saving === template.id}
							onchange={(event) => void changeMethod(template, event)}
						>
							{#each optionsFor(template) as method (method)}
								<option value={method} selected={method === currentMethod(template)}>
									{notificationMethodLabel(method)}
								</option>
							{/each}
						</select>
						{#if saving === template.id}
							<span class="text-content-muted text-xs" role="status">Saving…</span>
						{/if}
					</div>
				</div>
			{/each}
		</article>
	{/each}
</div>

{#if saved === 'updated'}
	<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">Notification method updated.</p>
{:else if saved === 'unchanged'}
	<p class="mt-3 text-sm text-[var(--ld-success)]" role="status">
		Notification method is already selected.
	</p>
{/if}
{#if error}
	<p class="mt-3 text-sm text-[var(--ld-danger)]" role="alert">{error}</p>
{/if}
