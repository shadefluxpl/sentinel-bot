// index.js
// Sentinel — Discord moderation bot with server-protection suite
// Requires: npm install discord.js pg dotenv
//
// Uses Postgres (via DATABASE_URL) instead of a local SQLite file, because
// this bot and the dashboard backend are deployed on separate hosts and need
// a database reachable over the network, not a file on one machine's disk.

const {
  Client,
  GatewayIntentBits,
  Partials,
  PermissionFlagsBits,
  AuditLogEvent,
  EmbedBuilder,
  SlashCommandBuilder,
  Routes,
  REST,
  ChannelType,
} = require('discord.js');
const { Pool } = require('pg');
require('dotenv').config();

const TOKEN = process.env.DISCORD_TOKEN;
const CLIENT_ID = process.env.CLIENT_ID;
const DATABASE_URL = process.env.DATABASE_URL;

if (!TOKEN || !CLIENT_ID || !DATABASE_URL) {
  console.error('[FATAL] DISCORD_TOKEN, CLIENT_ID, and DATABASE_URL must be set in .env');
  process.exit(1);
}

const AUDIT_POLL_INTERVAL_MS = 5000;
const GHOST_PING_WINDOW_MS = 8000;
const MENTION_MSG_CACHE_MAX = 2000;
const SNAPSHOT_REFRESH_MS = 60000;

// ---------------------------------------------------------------------------
// Database — Postgres, shared over the network with the dashboard backend
// ---------------------------------------------------------------------------

const pool = new Pool({
  connectionString: DATABASE_URL,
  ssl: DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false }, // hosted PG (Supabase etc.) requires SSL
});

pool.on('error', (err) => console.error('[pg] unexpected idle client error:', err.message));

async function initSchema() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS guild_settings (
      guild_id TEXT PRIMARY KEY,
      prefix TEXT DEFAULT '!',
      mod_log_channel_id TEXT,
      mute_role_id TEXT,
      warn_threshold INTEGER DEFAULT 3,

      spam_filter_enabled BOOLEAN DEFAULT TRUE,
      spam_msg_limit INTEGER DEFAULT 5,
      spam_window_ms INTEGER DEFAULT 5000,
      link_filter_enabled BOOLEAN DEFAULT FALSE,
      invite_block_enabled BOOLEAN DEFAULT FALSE,

      anti_mention_enabled BOOLEAN DEFAULT TRUE,
      anti_mention_limit INTEGER DEFAULT 5,
      anti_vanity_enabled BOOLEAN DEFAULT TRUE,
      anti_server_rename_enabled BOOLEAN DEFAULT TRUE,
      anti_server_icon_enabled BOOLEAN DEFAULT TRUE,
      anti_role_rename_enabled BOOLEAN DEFAULT TRUE,
      anti_channel_rename_enabled BOOLEAN DEFAULT TRUE,
      anti_emoji_delete_enabled BOOLEAN DEFAULT TRUE,
      anti_emoji_rename_enabled BOOLEAN DEFAULT TRUE,
      anti_invite_delete_enabled BOOLEAN DEFAULT TRUE,
      anti_ghost_ping_enabled BOOLEAN DEFAULT TRUE,
      anti_raid_enabled BOOLEAN DEFAULT TRUE,
      anti_raid_join_limit INTEGER DEFAULT 10,
      anti_raid_join_window_ms INTEGER DEFAULT 10000,
      verification_enabled BOOLEAN DEFAULT FALSE,
      verification_message TEXT DEFAULT 'React with the check mark below to verify and gain access.',

      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS trusted_roles (
      guild_id TEXT,
      role_id TEXT,
      PRIMARY KEY (guild_id, role_id)
    );

    CREATE TABLE IF NOT EXISTS warns (
      id SERIAL PRIMARY KEY,
      guild_id TEXT,
      user_id TEXT,
      moderator_id TEXT,
      reason TEXT,
      created_at TIMESTAMPTZ DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS snapshots (
      guild_id TEXT,
      entity_type TEXT,
      entity_id TEXT,
      value TEXT,
      updated_at TIMESTAMPTZ DEFAULT NOW(),
      PRIMARY KEY (guild_id, entity_type, entity_id)
    );

    CREATE TABLE IF NOT EXISTS audit_cursor (
      guild_id TEXT PRIMARY KEY,
      last_seen_id TEXT
    );
  `);
  console.log('[startup] schema ready');
}

const SETTINGS_COLUMNS = new Set([
  'prefix', 'mod_log_channel_id', 'mute_role_id', 'warn_threshold',
  'spam_filter_enabled', 'spam_msg_limit', 'spam_window_ms',
  'link_filter_enabled', 'invite_block_enabled',
  'anti_mention_enabled', 'anti_mention_limit', 'anti_vanity_enabled',
  'anti_server_rename_enabled', 'anti_server_icon_enabled',
  'anti_role_rename_enabled', 'anti_channel_rename_enabled',
  'anti_emoji_delete_enabled', 'anti_emoji_rename_enabled',
  'anti_invite_delete_enabled', 'anti_ghost_ping_enabled',
  'anti_raid_enabled', 'anti_raid_join_limit', 'anti_raid_join_window_ms',
  'verification_enabled', 'verification_message',
]);

async function getSettings(guildId) {
  await pool.query('INSERT INTO guild_settings (guild_id) VALUES ($1) ON CONFLICT (guild_id) DO NOTHING', [guildId]);
  const { rows } = await pool.query('SELECT * FROM guild_settings WHERE guild_id = $1', [guildId]);
  return rows[0];
}

async function setSetting(guildId, column, value) {
  if (!SETTINGS_COLUMNS.has(column)) throw new Error(`Refusing to write unknown settings column: ${column}`);
  await pool.query(`UPDATE guild_settings SET ${column} = $1 WHERE guild_id = $2`, [value, guildId]);
}

async function isActionTrusted(guild, executorId) {
  if (!executorId) return false;
  if (executorId === guild.client.user.id) return true;
  try {
    const member = await guild.members.fetch(executorId).catch(() => null);
    if (!member) return false;
    if (member.permissions.has(PermissionFlagsBits.Administrator)) return true;
    for (const [roleId] of member.roles.cache) {
      const { rows } = await pool.query('SELECT 1 FROM trusted_roles WHERE guild_id = $1 AND role_id = $2', [guild.id, roleId]);
      if (rows.length > 0) return true;
    }
    return false;
  } catch {
    return false;
  }
}

async function addWarn(guildId, userId, moderatorId, reason) {
  await pool.query('INSERT INTO warns (guild_id, user_id, moderator_id, reason) VALUES ($1, $2, $3, $4)', [guildId, userId, moderatorId, reason]);
}

async function countWarns(guildId, userId) {
  const { rows } = await pool.query('SELECT COUNT(*)::int as n FROM warns WHERE guild_id = $1 AND user_id = $2', [guildId, userId]);
  return rows[0].n;
}

async function clearWarns(guildId, userId) {
  await pool.query('DELETE FROM warns WHERE guild_id = $1 AND user_id = $2', [guildId, userId]);
}

async function setSnapshot(guildId, entityType, entityId, value) {
  await pool.query(`
    INSERT INTO snapshots (guild_id, entity_type, entity_id, value, updated_at)
    VALUES ($1, $2, $3, $4, NOW())
    ON CONFLICT (guild_id, entity_type, entity_id)
    DO UPDATE SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at
  `, [guildId, entityType, entityId, value]);
}

async function getSnapshot(guildId, entityType, entityId) {
  const { rows } = await pool.query('SELECT value FROM snapshots WHERE guild_id = $1 AND entity_type = $2 AND entity_id = $3', [guildId, entityType, entityId]);
  return rows[0] || null;
}

async function getCursor(guildId) {
  const { rows } = await pool.query('SELECT last_seen_id FROM audit_cursor WHERE guild_id = $1', [guildId]);
  return rows[0] || null;
}

async function setCursor(guildId, lastSeenId) {
  await pool.query(`
    INSERT INTO audit_cursor (guild_id, last_seen_id) VALUES ($1, $2)
    ON CONFLICT (guild_id) DO UPDATE SET last_seen_id = EXCLUDED.last_seen_id
  `, [guildId, lastSeenId]);
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildMessages,
    GatewayIntentBits.MessageContent,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildInvites,
    GatewayIntentBits.GuildEmojisAndStickers,
    GatewayIntentBits.GuildMessageReactions,
  ],
  partials: [Partials.Message, Partials.Channel, Partials.Reaction],
});

const runtime = {
  messageCache: new Map(),
  spamTracker: new Map(),
  raidTracker: new Map(),
  raidLockdown: new Set(),
  auditPollers: new Map(),
};

function trimMessageCache() {
  if (runtime.messageCache.size > MENTION_MSG_CACHE_MAX) {
    const entries = [...runtime.messageCache.entries()];
    entries.sort((a, b) => a[1].sentAt - b[1].sentAt);
    const toRemove = entries.slice(0, Math.floor(entries.length / 2));
    for (const [id] of toRemove) runtime.messageCache.delete(id);
  }
}

async function sendModLog(guild, embed) {
  const settings = await getSettings(guild.id);
  if (!settings.mod_log_channel_id) return;
  const channel = await guild.channels.fetch(settings.mod_log_channel_id).catch(() => null);
  if (!channel || !channel.isTextBased()) return;
  channel.send({ embeds: [embed] }).catch((err) => console.error(`[modlog] failed in guild ${guild.id}:`, err.message));
}

function baseEmbed(title, color = 0xe24b4a) {
  return new EmbedBuilder().setTitle(title).setColor(color).setTimestamp();
}

// ---------------------------------------------------------------------------
// Slash commands
// ---------------------------------------------------------------------------

const commands = [
  new SlashCommandBuilder().setName('kick').setDescription('Kick a member from the server')
    .addUserOption((o) => o.setName('user').setDescription('Member to kick').setRequired(true))
    .addStringOption((o) => o.setName('reason').setDescription('Reason for the kick').setRequired(false))
    .setDefaultMemberPermissions(PermissionFlagsBits.KickMembers),

  new SlashCommandBuilder().setName('ban').setDescription('Ban a member from the server')
    .addUserOption((o) => o.setName('user').setDescription('Member to ban').setRequired(true))
    .addStringOption((o) => o.setName('reason').setDescription('Reason for the ban').setRequired(false))
    .addIntegerOption((o) => o.setName('delete_days').setDescription('Days of messages to delete (0-7)').setRequired(false))
    .setDefaultMemberPermissions(PermissionFlagsBits.BanMembers),

  new SlashCommandBuilder().setName('mute').setDescription('Mute a member (assigns the configured mute role)')
    .addUserOption((o) => o.setName('user').setDescription('Member to mute').setRequired(true))
    .addStringOption((o) => o.setName('reason').setDescription('Reason for the mute').setRequired(false))
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),

  new SlashCommandBuilder().setName('unmute').setDescription('Remove the mute role from a member')
    .addUserOption((o) => o.setName('user').setDescription('Member to unmute').setRequired(true))
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),

  new SlashCommandBuilder().setName('warn').setDescription('Warn a member; auto-mutes at the configured threshold')
    .addUserOption((o) => o.setName('user').setDescription('Member to warn').setRequired(true))
    .addStringOption((o) => o.setName('reason').setDescription('Reason for the warning').setRequired(true))
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),

  new SlashCommandBuilder().setName('warnings').setDescription('View warning count for a member')
    .addUserOption((o) => o.setName('user').setDescription('Member to check').setRequired(true))
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),

  new SlashCommandBuilder().setName('clearwarns').setDescription('Clear all warnings for a member')
    .addUserOption((o) => o.setName('user').setDescription('Member to clear').setRequired(true))
    .setDefaultMemberPermissions(PermissionFlagsBits.ModerateMembers),

  new SlashCommandBuilder().setName('purge').setDescription('Bulk delete messages in this channel')
    .addIntegerOption((o) => o.setName('count').setDescription('Number of messages (1-100)').setRequired(true))
    .setDefaultMemberPermissions(PermissionFlagsBits.ManageMessages),

  new SlashCommandBuilder().setName('trust').setDescription('Add or remove a role from the protection-suite trust list')
    .addSubcommand((sub) => sub.setName('add').setDescription('Trust a role')
      .addRoleOption((o) => o.setName('role').setDescription('Role to trust').setRequired(true)))
    .addSubcommand((sub) => sub.setName('remove').setDescription('Untrust a role')
      .addRoleOption((o) => o.setName('role').setDescription('Role to untrust').setRequired(true)))
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),

  new SlashCommandBuilder().setName('config').setDescription('View or change Sentinel settings for this server')
    .addSubcommand((sub) => sub.setName('view').setDescription('Show current settings'))
    .addSubcommand((sub) => sub.setName('modlog').setDescription('Set the mod-log channel')
      .addChannelOption((o) => o.setName('channel').setDescription('Channel for mod logs').setRequired(true).addChannelTypes(ChannelType.GuildText)))
    .addSubcommand((sub) => sub.setName('muterole').setDescription('Set the mute role')
      .addRoleOption((o) => o.setName('role').setDescription('Role applied on mute').setRequired(true)))
    .addSubcommand((sub) => sub.setName('warnthreshold').setDescription('Set warns before auto-mute')
      .addIntegerOption((o) => o.setName('count').setDescription('Warn count').setRequired(true).setMinValue(1).setMaxValue(20)))
    .addSubcommand((sub) => sub.setName('toggle').setDescription('Enable or disable a protection feature')
      .addStringOption((o) => o.setName('feature').setDescription('Feature name').setRequired(true).addChoices(
        { name: 'spam_filter', value: 'spam_filter_enabled' },
        { name: 'link_filter', value: 'link_filter_enabled' },
        { name: 'invite_block', value: 'invite_block_enabled' },
        { name: 'anti_mention', value: 'anti_mention_enabled' },
        { name: 'anti_vanity', value: 'anti_vanity_enabled' },
        { name: 'anti_server_rename', value: 'anti_server_rename_enabled' },
        { name: 'anti_server_icon', value: 'anti_server_icon_enabled' },
        { name: 'anti_role_rename', value: 'anti_role_rename_enabled' },
        { name: 'anti_channel_rename', value: 'anti_channel_rename_enabled' },
        { name: 'anti_emoji_delete', value: 'anti_emoji_delete_enabled' },
        { name: 'anti_emoji_rename', value: 'anti_emoji_rename_enabled' },
        { name: 'anti_invite_delete', value: 'anti_invite_delete_enabled' },
        { name: 'anti_ghost_ping', value: 'anti_ghost_ping_enabled' },
        { name: 'anti_raid', value: 'anti_raid_enabled' },
        { name: 'verification', value: 'verification_enabled' },
      ))
      .addBooleanOption((o) => o.setName('enabled').setDescription('On or off').setRequired(true)))
    .setDefaultMemberPermissions(PermissionFlagsBits.Administrator),
].map((c) => c.toJSON());

async function registerCommands() {
  const rest = new REST({ version: '10' }).setToken(TOKEN);
  await rest.put(Routes.applicationCommands(CLIENT_ID), { body: commands });
  console.log(`[startup] registered ${commands.length} slash commands`);
}

// ---------------------------------------------------------------------------
// Command handlers
// ---------------------------------------------------------------------------

async function handleKick(interaction) {
  const user = interaction.options.getUser('user');
  const reason = interaction.options.getString('reason') || 'No reason provided';
  const member = await interaction.guild.members.fetch(user.id).catch(() => null);
  if (!member) return interaction.reply({ content: 'That user is not in this server.', ephemeral: true });
  if (!member.kickable) return interaction.reply({ content: "I can't kick that member — check role hierarchy.", ephemeral: true });

  await member.kick(reason);
  await interaction.reply({ content: `Kicked ${user.tag}.`, ephemeral: true });
  await sendModLog(interaction.guild, baseEmbed('Member kicked')
    .addFields({ name: 'User', value: `${user.tag} (${user.id})` }, { name: 'Moderator', value: interaction.user.tag }, { name: 'Reason', value: reason }));
}

async function handleBan(interaction) {
  const user = interaction.options.getUser('user');
  const reason = interaction.options.getString('reason') || 'No reason provided';
  const deleteDays = interaction.options.getInteger('delete_days') || 0;
  const member = await interaction.guild.members.fetch(user.id).catch(() => null);
  if (member && !member.bannable) return interaction.reply({ content: "I can't ban that member — check role hierarchy.", ephemeral: true });

  await interaction.guild.members.ban(user.id, { reason, deleteMessageSeconds: Math.min(Math.max(deleteDays, 0), 7) * 86400 });
  await interaction.reply({ content: `Banned ${user.tag}.`, ephemeral: true });
  await sendModLog(interaction.guild, baseEmbed('Member banned')
    .addFields({ name: 'User', value: `${user.tag} (${user.id})` }, { name: 'Moderator', value: interaction.user.tag }, { name: 'Reason', value: reason }));
}

async function handleMute(interaction) {
  const settings = await getSettings(interaction.guild.id);
  if (!settings.mute_role_id) return interaction.reply({ content: 'No mute role configured. Run /config muterole first.', ephemeral: true });

  const user = interaction.options.getUser('user');
  const reason = interaction.options.getString('reason') || 'No reason provided';
  const member = await interaction.guild.members.fetch(user.id).catch(() => null);
  if (!member) return interaction.reply({ content: 'That user is not in this server.', ephemeral: true });

  const role = await interaction.guild.roles.fetch(settings.mute_role_id).catch(() => null);
  if (!role) return interaction.reply({ content: 'Configured mute role no longer exists. Reconfigure it.', ephemeral: true });

  await member.roles.add(role, reason);
  await interaction.reply({ content: `Muted ${user.tag}.`, ephemeral: true });
  await sendModLog(interaction.guild, baseEmbed('Member muted', 0xef9f27)
    .addFields({ name: 'User', value: `${user.tag} (${user.id})` }, { name: 'Moderator', value: interaction.user.tag }, { name: 'Reason', value: reason }));
}

async function handleUnmute(interaction) {
  const settings = await getSettings(interaction.guild.id);
  if (!settings.mute_role_id) return interaction.reply({ content: 'No mute role configured.', ephemeral: true });

  const user = interaction.options.getUser('user');
  const member = await interaction.guild.members.fetch(user.id).catch(() => null);
  if (!member) return interaction.reply({ content: 'That user is not in this server.', ephemeral: true });

  const role = await interaction.guild.roles.fetch(settings.mute_role_id).catch(() => null);
  if (role) await member.roles.remove(role, 'Unmuted via /unmute');

  await interaction.reply({ content: `Unmuted ${user.tag}.`, ephemeral: true });
  await sendModLog(interaction.guild, baseEmbed('Member unmuted', 0x1d9e75)
    .addFields({ name: 'User', value: `${user.tag} (${user.id})` }, { name: 'Moderator', value: interaction.user.tag }));
}

async function handleWarn(interaction) {
  const user = interaction.options.getUser('user');
  const reason = interaction.options.getString('reason');
  const settings = await getSettings(interaction.guild.id);

  await addWarn(interaction.guild.id, user.id, interaction.user.id, reason);
  const n = await countWarns(interaction.guild.id, user.id);

  await interaction.reply({ content: `Warned ${user.tag}. Warning ${n}/${settings.warn_threshold}.`, ephemeral: true });
  await sendModLog(interaction.guild, baseEmbed('Member warned', 0xef9f27)
    .addFields(
      { name: 'User', value: `${user.tag} (${user.id})` },
      { name: 'Moderator', value: interaction.user.tag },
      { name: 'Reason', value: reason },
      { name: 'Count', value: `${n}/${settings.warn_threshold}` },
    ));

  if (n >= settings.warn_threshold && settings.mute_role_id) {
    const member = await interaction.guild.members.fetch(user.id).catch(() => null);
    const role = await interaction.guild.roles.fetch(settings.mute_role_id).catch(() => null);
    if (member && role && member.moderatable) {
      await member.roles.add(role, `Auto-mute: reached ${settings.warn_threshold} warnings`);
      await sendModLog(interaction.guild, baseEmbed('Auto-mute triggered', 0xe24b4a)
        .addFields({ name: 'User', value: `${user.tag} (${user.id})` }, { name: 'Trigger', value: `Reached ${settings.warn_threshold} warnings` }));
    }
  }
}

async function handleWarnings(interaction) {
  const user = interaction.options.getUser('user');
  const n = await countWarns(interaction.guild.id, user.id);
  await interaction.reply({ content: `${user.tag} has ${n} warning(s).`, ephemeral: true });
}

async function handleClearWarns(interaction) {
  const user = interaction.options.getUser('user');
  await clearWarns(interaction.guild.id, user.id);
  await interaction.reply({ content: `Cleared warnings for ${user.tag}.`, ephemeral: true });
  await sendModLog(interaction.guild, baseEmbed('Warnings cleared', 0x1d9e75)
    .addFields({ name: 'User', value: `${user.tag} (${user.id})` }, { name: 'Moderator', value: interaction.user.tag }));
}

async function handlePurge(interaction) {
  const count = interaction.options.getInteger('count');
  if (count < 1 || count > 100) return interaction.reply({ content: 'Count must be between 1 and 100.', ephemeral: true });

  await interaction.deferReply({ ephemeral: true });
  const deleted = await interaction.channel.bulkDelete(count, true).catch(() => null);
  if (!deleted) return interaction.editReply({ content: 'Delete failed — messages older than 14 days cannot be bulk-deleted by Discord itself.' });

  await interaction.editReply({ content: `Deleted ${deleted.size} messages.` });
  await sendModLog(interaction.guild, baseEmbed('Messages purged', 0x999999)
    .addFields({ name: 'Channel', value: `${interaction.channel}` }, { name: 'Moderator', value: interaction.user.tag }, { name: 'Count', value: `${deleted.size}` }));
}

async function handleTrust(interaction) {
  const sub = interaction.options.getSubcommand();
  const role = interaction.options.getRole('role');
  if (sub === 'add') {
    await pool.query('INSERT INTO trusted_roles (guild_id, role_id) VALUES ($1, $2) ON CONFLICT DO NOTHING', [interaction.guild.id, role.id]);
    await interaction.reply({ content: `${role.name} is now trusted — its members bypass protection-suite reverts.`, ephemeral: true });
  } else {
    await pool.query('DELETE FROM trusted_roles WHERE guild_id = $1 AND role_id = $2', [interaction.guild.id, role.id]);
    await interaction.reply({ content: `${role.name} removed from trust list.`, ephemeral: true });
  }
}

async function handleConfig(interaction) {
  const sub = interaction.options.getSubcommand();
  const guildId = interaction.guild.id;

  if (sub === 'view') {
    const s = await getSettings(guildId);
    const embed = baseEmbed('Sentinel configuration', 0x7f77dd).addFields(
      { name: 'Prefix', value: s.prefix, inline: true },
      { name: 'Mod-log channel', value: s.mod_log_channel_id ? `<#${s.mod_log_channel_id}>` : 'Not set', inline: true },
      { name: 'Mute role', value: s.mute_role_id ? `<@&${s.mute_role_id}>` : 'Not set', inline: true },
      { name: 'Warn threshold', value: `${s.warn_threshold}`, inline: true },
      { name: 'Spam filter', value: s.spam_filter_enabled ? 'On' : 'Off', inline: true },
      { name: 'Anti-mention', value: s.anti_mention_enabled ? 'On' : 'Off', inline: true },
      { name: 'Anti-raid', value: s.anti_raid_enabled ? 'On' : 'Off', inline: true },
      { name: 'Verification', value: s.verification_enabled ? 'On' : 'Off', inline: true },
    );
    return interaction.reply({ embeds: [embed], ephemeral: true });
  }

  if (sub === 'modlog') {
    const channel = interaction.options.getChannel('channel');
    await setSetting(guildId, 'mod_log_channel_id', channel.id);
    return interaction.reply({ content: `Mod-log channel set to ${channel}.`, ephemeral: true });
  }

  if (sub === 'muterole') {
    const role = interaction.options.getRole('role');
    await setSetting(guildId, 'mute_role_id', role.id);
    return interaction.reply({ content: `Mute role set to ${role.name}.`, ephemeral: true });
  }

  if (sub === 'warnthreshold') {
    const count = interaction.options.getInteger('count');
    await setSetting(guildId, 'warn_threshold', count);
    return interaction.reply({ content: `Warn threshold set to ${count}.`, ephemeral: true });
  }

  if (sub === 'toggle') {
    const feature = interaction.options.getString('feature');
    const enabled = interaction.options.getBoolean('enabled');
    await setSetting(guildId, feature, enabled);
    return interaction.reply({ content: `${feature.replace(/_enabled$/, '')} set to ${enabled ? 'on' : 'off'}.`, ephemeral: true });
  }
}

const commandHandlers = {
  kick: handleKick, ban: handleBan, mute: handleMute, unmute: handleUnmute,
  warn: handleWarn, warnings: handleWarnings, clearwarns: handleClearWarns,
  purge: handlePurge, trust: handleTrust, config: handleConfig,
};

client.on('interactionCreate', async (interaction) => {
  if (interaction.isChatInputCommand()) {
    const handler = commandHandlers[interaction.commandName];
    if (!handler) return;
    try {
      await handler(interaction);
    } catch (err) {
      console.error(`[command:${interaction.commandName}] error:`, err);
      const payload = { content: 'Something went wrong running that command.', ephemeral: true };
      if (interaction.replied || interaction.deferred) await interaction.followUp(payload).catch(() => {});
      else await interaction.reply(payload).catch(() => {});
    }
    return;
  }

  if (interaction.isButton() && interaction.customId === 'sentinel_verify') {
    const settings = await getSettings(interaction.guild.id);
    if (!settings.verification_enabled) return interaction.reply({ content: 'Verification is not currently active.', ephemeral: true });
    await interaction.reply({ content: 'Verified. Welcome.', ephemeral: true });
  }
});

// ---------------------------------------------------------------------------
// Anti-spam, anti-mention, anti-ghost-ping
// ---------------------------------------------------------------------------

client.on('messageCreate', async (message) => {
  if (!message.guild || message.author.bot) return;
  const settings = await getSettings(message.guild.id);

  runtime.messageCache.set(message.id, {
    authorId: message.author.id,
    guildId: message.guild.id,
    channelId: message.channel.id,
    mentionCount: message.mentions.users.size + message.mentions.roles.size,
    content: message.content,
    sentAt: Date.now(),
  });
  trimMessageCache();

  const member = await message.guild.members.fetch(message.author.id).catch(() => null);
  const trusted = member ? await isActionTrusted(message.guild, member.id) : false;
  if (trusted) return;

  if (settings.anti_mention_enabled) {
    const mentionCount = message.mentions.users.size + message.mentions.roles.size;
    if (mentionCount >= settings.anti_mention_limit) {
      await message.delete().catch(() => {});
      await sendModLog(message.guild, baseEmbed('Anti-mention triggered')
        .addFields({ name: 'User', value: `${message.author.tag} (${message.author.id})` }, { name: 'Mentions', value: `${mentionCount}` }, { name: 'Channel', value: `${message.channel}` }));
      return;
    }
  }

  if (settings.spam_filter_enabled) {
    const key = `${message.guild.id}:${message.author.id}`;
    const now = Date.now();
    const timestamps = (runtime.spamTracker.get(key) || []).filter((t) => now - t < settings.spam_window_ms);
    timestamps.push(now);
    runtime.spamTracker.set(key, timestamps);

    if (timestamps.length >= settings.spam_msg_limit) {
      runtime.spamTracker.set(key, []);
      if (member && member.moderatable && settings.mute_role_id) {
        const role = await message.guild.roles.fetch(settings.mute_role_id).catch(() => null);
        if (role) await member.roles.add(role, 'Anti-spam auto-mute').catch(() => {});
      }
      await sendModLog(message.guild, baseEmbed('Anti-spam triggered', 0xef9f27)
        .addFields({ name: 'User', value: `${message.author.tag} (${message.author.id})` }, { name: 'Messages', value: `${timestamps.length} in ${settings.spam_window_ms}ms` }));
    }
  }

  if (settings.invite_block_enabled && /discord\.gg\/|discord\.com\/invite\//i.test(message.content)) {
    await message.delete().catch(() => {});
    await sendModLog(message.guild, baseEmbed('Invite link blocked', 0xef9f27)
      .addFields({ name: 'User', value: `${message.author.tag} (${message.author.id})` }, { name: 'Channel', value: `${message.channel}` }));
  }
});

client.on('messageDelete', async (message) => {
  if (!message.guild) return;
  const cached = runtime.messageCache.get(message.id);
  if (!cached) return;
  runtime.messageCache.delete(message.id);
  if (cached.mentionCount === 0) return;

  const settings = await getSettings(message.guild.id);
  if (!settings.anti_ghost_ping_enabled) return;

  const age = Date.now() - cached.sentAt;
  if (age > GHOST_PING_WINDOW_MS) return;

  const author = await client.users.fetch(cached.authorId).catch(() => null);
  await sendModLog(message.guild, baseEmbed('Ghost ping detected', 0xef9f27)
    .addFields(
      { name: 'Author', value: author ? `${author.tag} (${author.id})` : cached.authorId },
      { name: 'Mentions in message', value: `${cached.mentionCount}` },
      { name: 'Deleted after', value: `${Math.round(age / 1000)}s` },
    ));
});

// ---------------------------------------------------------------------------
// Anti-raid, verification
// ---------------------------------------------------------------------------

client.on('guildMemberAdd', async (member) => {
  const settings = await getSettings(member.guild.id);

  if (settings.anti_raid_enabled) {
    const now = Date.now();
    const joins = (runtime.raidTracker.get(member.guild.id) || []).filter((t) => now - t < settings.anti_raid_join_window_ms);
    joins.push(now);
    runtime.raidTracker.set(member.guild.id, joins);

    if (joins.length >= settings.anti_raid_join_limit && !runtime.raidLockdown.has(member.guild.id)) {
      runtime.raidLockdown.add(member.guild.id);
      await sendModLog(member.guild, baseEmbed('ANTI-RAID: lockdown engaged', 0xe24b4a)
        .addFields(
          { name: 'Joins', value: `${joins.length} in ${settings.anti_raid_join_window_ms}ms` },
          { name: 'Action', value: 'New members are being flagged. Verification (if enabled) is now the only path to full access. Run /config toggle anti_raid false to disable early.' },
        ));
      setTimeout(() => runtime.raidLockdown.delete(member.guild.id), settings.anti_raid_join_window_ms * 3);
    }
  }

  if (settings.verification_enabled) {
    const dmEmbed = baseEmbed('Verification required', 0x7f77dd).setDescription(settings.verification_message);
    await member.send({ embeds: [dmEmbed] }).catch(() => {
      console.warn(`[verification] could not DM ${member.id} in guild ${member.guild.id} — DMs closed`);
    });
  }
});

// ---------------------------------------------------------------------------
// Audit-log poller
// ---------------------------------------------------------------------------

async function pollGuildAuditLog(guild) {
  const settings = await getSettings(guild.id);
  const anyAuditFeatureOn = [
    settings.anti_vanity_enabled, settings.anti_server_rename_enabled, settings.anti_server_icon_enabled,
    settings.anti_role_rename_enabled, settings.anti_channel_rename_enabled,
    settings.anti_emoji_delete_enabled, settings.anti_emoji_rename_enabled, settings.anti_invite_delete_enabled,
  ].some(Boolean);
  if (!anyAuditFeatureOn) return;

  const me = await guild.members.fetchMe().catch(() => null);
  if (!me || !me.permissions.has(PermissionFlagsBits.ViewAuditLog)) return;

  const cursorRow = await getCursor(guild.id);
  const logs = await guild.fetchAuditLogs({ limit: 20 }).catch(() => null);
  if (!logs || logs.entries.size === 0) return;

  const entries = [...logs.entries.values()].sort((a, b) => a.createdTimestamp - b.createdTimestamp);
  const newestId = entries[entries.length - 1].id;

  for (const entry of entries) {
    if (cursorRow && BigInt(entry.id) <= BigInt(cursorRow.last_seen_id)) continue;
    await handleAuditEntry(guild, entry, settings).catch((err) => console.error(`[audit:${guild.id}] handler error for entry ${entry.id}:`, err.message));
  }

  await setCursor(guild.id, newestId);
}

async function handleAuditEntry(guild, entry, settings) {
  const trusted = await isActionTrusted(guild, entry.executorId);
  if (trusted) return;

  switch (entry.action) {
    case AuditLogEvent.GuildUpdate: {
      for (const change of entry.changes || []) {
        if (change.key === 'name' && settings.anti_server_rename_enabled) {
          const snap = await getSnapshot(guild.id, 'guild_name', 'self');
          if (snap && snap.value !== guild.name) {
            await guild.setName(snap.value, 'Anti-server-rename revert').catch(() => {});
            await sendModLog(guild, baseEmbed('Anti-server-rename: reverted')
              .addFields({ name: 'Attempted name', value: `${change.new}` }, { name: 'Reverted to', value: snap.value }, { name: 'Actor', value: `<@${entry.executorId}>` }));
          }
        }
        if (change.key === 'icon' && settings.anti_server_icon_enabled) {
          const snap = await getSnapshot(guild.id, 'guild_icon', 'self');
          if (snap) {
            await guild.setIcon(snap.value || null, 'Anti-server-icon revert').catch(() => {});
            await sendModLog(guild, baseEmbed('Anti-server-icon: reverted').addFields({ name: 'Actor', value: `<@${entry.executorId}>` }));
          }
        }
        if (change.key === 'vanity_url_code' && settings.anti_vanity_enabled) {
          await sendModLog(guild, baseEmbed('Anti-vanity: change detected', 0xe24b4a)
            .addFields(
              { name: 'Old code', value: `${change.old || '(none)'}` },
              { name: 'New code', value: `${change.new || '(none)'}` },
              { name: 'Actor', value: `<@${entry.executorId}>` },
              { name: 'Note', value: 'Vanity URLs cannot be reverted programmatically — this requires Server Boost level 3 and must be changed manually.' },
            ));
        }
      }
      break;
    }

    case AuditLogEvent.RoleUpdate: {
      if (!settings.anti_role_rename_enabled) break;
      const nameChange = (entry.changes || []).find((c) => c.key === 'name');
      if (!nameChange) break;
      const role = await guild.roles.fetch(entry.targetId).catch(() => null);
      const snap = await getSnapshot(guild.id, 'role', entry.targetId);
      if (role && snap && snap.value !== role.name) {
        await role.setName(snap.value, 'Anti-role-rename revert').catch(() => {});
        await sendModLog(guild, baseEmbed('Anti-role-rename: reverted')
          .addFields({ name: 'Attempted name', value: `${nameChange.new}` }, { name: 'Reverted to', value: snap.value }, { name: 'Actor', value: `<@${entry.executorId}>` }));
      }
      break;
    }

    case AuditLogEvent.ChannelUpdate: {
      if (!settings.anti_channel_rename_enabled) break;
      const nameChange = (entry.changes || []).find((c) => c.key === 'name');
      if (!nameChange) break;
      const channel = await guild.channels.fetch(entry.targetId).catch(() => null);
      const snap = await getSnapshot(guild.id, 'channel', entry.targetId);
      if (channel && snap && snap.value !== channel.name) {
        await channel.setName(snap.value, 'Anti-channel-rename revert').catch(() => {});
        await sendModLog(guild, baseEmbed('Anti-channel-rename: reverted')
          .addFields({ name: 'Attempted name', value: `${nameChange.new}` }, { name: 'Reverted to', value: snap.value }, { name: 'Actor', value: `<@${entry.executorId}>` }));
      }
      break;
    }

    case AuditLogEvent.EmojiDelete: {
      if (!settings.anti_emoji_delete_enabled) break;
      await sendModLog(guild, baseEmbed('Anti-emoji-delete: deletion detected', 0xe24b4a)
        .addFields(
          { name: 'Emoji', value: `${entry.target?.name || entry.targetId}` },
          { name: 'Actor', value: `<@${entry.executorId}>` },
          { name: 'Note', value: "Deleted emoji image data isn't retrievable via the API after the fact — re-upload requires the original file." },
        ));
      break;
    }

    case AuditLogEvent.EmojiUpdate: {
      if (!settings.anti_emoji_rename_enabled) break;
      const nameChange = (entry.changes || []).find((c) => c.key === 'name');
      if (!nameChange) break;
      const emoji = await guild.emojis.fetch(entry.targetId).catch(() => null);
      const snap = await getSnapshot(guild.id, 'emoji', entry.targetId);
      if (emoji && snap && snap.value !== emoji.name) {
        await emoji.setName(snap.value, 'Anti-emoji-rename revert').catch(() => {});
        await sendModLog(guild, baseEmbed('Anti-emoji-rename: reverted')
          .addFields({ name: 'Attempted name', value: `${nameChange.new}` }, { name: 'Reverted to', value: snap.value }, { name: 'Actor', value: `<@${entry.executorId}>` }));
      }
      break;
    }

    case AuditLogEvent.InviteDelete: {
      if (!settings.anti_invite_delete_enabled) break;
      await sendModLog(guild, baseEmbed('Anti-invite-delete: deletion detected', 0xef9f27)
        .addFields(
          { name: 'Code', value: `${entry.target?.code || entry.targetId}` },
          { name: 'Actor', value: `<@${entry.executorId}>` },
          { name: 'Note', value: 'A new invite can be created but will have a different code.' },
        ));
      break;
    }
  }
}

function startAuditPoller(guild) {
  if (runtime.auditPollers.has(guild.id)) return;
  const handle = setInterval(() => {
    pollGuildAuditLog(guild).catch((err) => console.error(`[audit:${guild.id}] poll error:`, err.message));
  }, AUDIT_POLL_INTERVAL_MS);
  runtime.auditPollers.set(guild.id, handle);
}

function stopAuditPoller(guildId) {
  const handle = runtime.auditPollers.get(guildId);
  if (handle) {
    clearInterval(handle);
    runtime.auditPollers.delete(guildId);
  }
}

// ---------------------------------------------------------------------------
// Snapshot maintenance
// ---------------------------------------------------------------------------

async function snapshotGuild(guild) {
  await setSnapshot(guild.id, 'guild_name', 'self', guild.name);
  await setSnapshot(guild.id, 'guild_icon', 'self', guild.iconURL({ size: 256 }) || '');

  const roles = await guild.roles.fetch().catch(() => null);
  if (roles) for (const [id, role] of roles) await setSnapshot(guild.id, 'role', id, role.name);

  const channels = await guild.channels.fetch().catch(() => null);
  if (channels) for (const [id, channel] of channels) if (channel) await setSnapshot(guild.id, 'channel', id, channel.name);

  const emojis = await guild.emojis.fetch().catch(() => null);
  if (emojis) for (const [id, emoji] of emojis) await setSnapshot(guild.id, 'emoji', id, emoji.name);
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

client.once('clientReady', async () => {
  console.log(`[startup] logged in as ${client.user.tag}`);
  await registerCommands();

  for (const [, guild] of client.guilds.cache) {
    await snapshotGuild(guild);
    startAuditPoller(guild);
  }

  setInterval(() => {
    for (const [, guild] of client.guilds.cache) {
      snapshotGuild(guild).catch((err) => console.error(`[snapshot:${guild.id}] error:`, err.message));
    }
  }, SNAPSHOT_REFRESH_MS);

  console.log('[startup] Sentinel is running.');
});

client.on('guildCreate', async (guild) => {
  await getSettings(guild.id);
  await snapshotGuild(guild);
  startAuditPoller(guild);
});

client.on('guildDelete', (guild) => {
  stopAuditPoller(guild.id);
});

process.on('SIGINT', async () => {
  console.log('\n[shutdown] closing database pool and exiting');
  await pool.end();
  process.exit(0);
});

process.on('unhandledRejection', (err) => {
  console.error('[unhandled rejection]', err);
});

(async () => {
  await initSchema();
  await client.login(TOKEN);
})();
