package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.cloudbees.plugins.credentials.Credentials;
import com.cloudbees.plugins.credentials.CredentialsProvider;
import com.cloudbees.plugins.credentials.CredentialsStore;
import com.cloudbees.plugins.credentials.CredentialsStoreAction;
import com.cloudbees.plugins.credentials.domains.Domain;
import edu.umd.cs.findbugs.annotations.NonNull;
import edu.umd.cs.findbugs.annotations.Nullable;
import hudson.model.Item;
import hudson.model.ModelObject;
import hudson.security.Permission;
import java.util.Collections;
import java.util.List;
import java.util.function.Supplier;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;
import org.kohsuke.stapler.export.ExportedBean;
import org.springframework.security.core.Authentication;

/**
 * Shows the credentials a vault provides in a folder. Credentials are managed in Key Vault, so only viewing them is
 * ever permitted, and only with the permissions of the folder itself.
 * <p>
 * The credentials plugin derives a store's URL from the outermost class of the store, so each subclass needs a
 * different outermost class to keep the URLs of stores on the same folder apart.
 */
@Restricted(NoExternalUse.class)
public abstract class ReadOnlyAzureCredentialsStore extends CredentialsStore {
    private final Item context;
    private final Supplier<List<? extends Credentials>> credentials;
    private final ReadOnlyAzureCredentialsStoreAction action;

    protected ReadOnlyAzureCredentialsStore(
            Class<? extends CredentialsProvider> provider,
            Item context,
            Supplier<List<? extends Credentials>> credentials,
            String displayName) {
        super(provider);
        this.context = context;
        this.credentials = credentials;
        this.action = new ReadOnlyAzureCredentialsStoreAction(this, displayName);
    }

    @NonNull
    @Override
    public ModelObject getContext() {
        return context;
    }

    @Override
    public boolean hasPermission2(@NonNull Authentication authentication, @NonNull Permission permission) {
        return CredentialsProvider.VIEW.equals(permission)
                && context.getACL().hasPermission2(authentication, permission);
    }

    @NonNull
    @Override
    public List<Credentials> getCredentials(@NonNull Domain domain) {
        if (Domain.global().equals(domain) && hasPermission(CredentialsProvider.VIEW)) {
            return Collections.unmodifiableList(credentials.get());
        }
        return Collections.emptyList();
    }

    @Override
    public boolean addCredentials(@NonNull Domain domain, @NonNull Credentials credentials) {
        throw new UnsupportedOperationException(
                "Jenkins may not add credentials to Azure Key Vault");
    }

    @Override
    public boolean removeCredentials(@NonNull Domain domain, @NonNull Credentials credentials) {
        throw new UnsupportedOperationException(
                "Jenkins may not remove credentials in Azure Key Vault");
    }

    @Override
    public boolean updateCredentials(@NonNull Domain domain, @NonNull Credentials credentials,
                                     @NonNull Credentials credentials1) {
        throw new UnsupportedOperationException(
                "Jenkins may not update credentials in Azure Key Vault");
    }

    @Nullable
    @Override
    public CredentialsStoreAction getStoreAction() {
        return action;
    }

    /**
     * Expose the store. The icons are registered by the global store's action.
     */
    @Restricted(NoExternalUse.class)
    @ExportedBean
    public static final class ReadOnlyAzureCredentialsStoreAction extends CredentialsStoreAction {

        private final CredentialsStore store;
        private final String displayName;

        private ReadOnlyAzureCredentialsStoreAction(CredentialsStore store, String displayName) {
            this.store = store;
            this.displayName = displayName;
        }

        @Override
        @NonNull
        public CredentialsStore getStore() {
            return store;
        }

        @Override
        public String getIconClassName() {
            return isVisible()
                    ? "icon-azure-key-vault-credentials-store"
                    : null;
        }

        @Override
        public String getDisplayName() {
            return displayName;
        }
    }
}
