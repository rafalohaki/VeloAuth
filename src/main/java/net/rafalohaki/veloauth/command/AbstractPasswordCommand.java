package net.rafalohaki.veloauth.command;

import com.velocitypowered.api.command.SimpleCommand;
import com.velocitypowered.api.proxy.Player;
import net.rafalohaki.veloauth.config.Settings;
import net.rafalohaki.veloauth.lifecycle.ConnectionLifecycleRegistry;

/**
 * Execution skeleton shared by the password commands: player/argument unpacking, password-policy
 * validation, and connection-operation capture happen once here. Subclasses own their permission
 * gate and the command-specific flow that runs with the validated inputs.
 */
abstract class AbstractPasswordCommand implements SimpleCommand {

    final CommandContext ctx;
    private final String usageKey;
    private final int passwordArgumentIndex;
    private final boolean requireConfirmation;

    AbstractPasswordCommand(CommandContext ctx, String usageKey, int passwordArgumentIndex,
                            boolean requireConfirmation) {
        this.ctx = ctx;
        this.usageKey = usageKey;
        this.passwordArgumentIndex = passwordArgumentIndex;
        this.requireConfirmation = requireConfirmation;
    }

    @Override
    @SuppressWarnings("FutureReturnValueIgnored")
    public final void execute(Invocation invocation) {
        if (!authorizeInvocation(invocation)) {
            return;
        }
        CommandHelper.PasswordCommandInputs inputs =
                CommandHelper.requirePasswordCommandInputs(
                        invocation, ctx, usageKey, passwordArgumentIndex, requireConfirmation);
        if (inputs == null) {
            return;
        }
        beginPasswordFlow(inputs.player(), inputs.first(), inputs.second(),
                inputs.passwordSettings(), inputs.operation());
    }

    boolean authorizeInvocation(Invocation invocation) {
        return true;
    }

    abstract void beginPasswordFlow(
            Player player, String first, String second,
            Settings.PasswordSettings passwordSettings,
            ConnectionLifecycleRegistry.Operation operation);
}
