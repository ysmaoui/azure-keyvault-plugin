package org.jenkinsci.plugins.azurekeyvaultplugin.provider;

import com.cloudbees.plugins.credentials.CredentialsScope;
import com.cloudbees.plugins.credentials.common.IdCredentials;
import edu.umd.cs.findbugs.annotations.CheckForNull;
import edu.umd.cs.findbugs.annotations.NonNull;
import hudson.model.Item;
import hudson.model.ItemGroup;
import hudson.model.ModelObject;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Level;
import java.util.logging.Logger;
import java.util.stream.Collectors;
import org.kohsuke.accmod.Restricted;
import org.kohsuke.accmod.restrictions.NoExternalUse;

/**
 * Decides which vault credentials a context sees, based on the {@value #TAG} tag of their secrets.
 * <p>
 * A secret tagged with folder {@code F} is visible in {@code F} and its sub-folders. A secret without the tag is
 * visible everywhere. When several visible secrets share a credential ID, the one with the longest matching folder
 * wins, so a folder can override a global credential.
 */
@Restricted(NoExternalUse.class)
public final class FolderScope {
    private static final Logger LOG = Logger.getLogger(FolderScope.class.getName());

    public static final String TAG = "jenkins-folder";

    private static final int NOT_VISIBLE = -1;

    private FolderScope() {
    }

    /**
     * @return the normalized folder paths of the {@value #TAG} tag, empty if the tag is not set
     * @throws IllegalArgumentException if the tag lists no folder, or is set on a secret with {@link CredentialsScope#SYSTEM} scope
     */
    @NonNull
    public static List<String> foldersOf(@NonNull Map<String, String> tags, @NonNull CredentialsScope scope) {
        String value = tags.get(TAG);
        if (value == null) {
            return List.of();
        }
        if (scope == CredentialsScope.SYSTEM) {
            throw new IllegalArgumentException("SYSTEM scope can not be combined with tag " + TAG);
        }
        List<String> folders = Arrays.stream(value.split(","))
                .map(FolderScope::normalize)
                .filter(path -> !path.isEmpty())
                .distinct()
                .toList();
        if (folders.isEmpty()) {
            throw new IllegalArgumentException("tag " + TAG + " lists no folder");
        }
        return folders;
    }

    private static String normalize(String path) {
        return Arrays.stream(path.trim().split("/"))
                .filter(part -> !part.isEmpty())
                .collect(Collectors.joining("/"));
    }

    /**
     * @return the folder path that scoping matches against, or {@code null} for the root
     */
    @CheckForNull
    public static String contextPath(@CheckForNull ModelObject context) {
        if (context instanceof ItemGroup && context instanceof Item item) {
            return item.getFullName();
        }
        if (context instanceof Item item && item.getParent() instanceof Item parent) {
            return parent.getFullName();
        }
        return null;
    }

    /**
     * @param contextPath see {@link #contextPath(ModelObject)}
     * @param includeSystem whether credentials with {@link CredentialsScope#SYSTEM} scope are visible
     * @return the credentials visible in the context, by ID
     */
    @NonNull
    public static Map<String, IdCredentials> visibleIn(
            @NonNull List<VaultCredential> all, @CheckForNull String contextPath, boolean includeSystem) {
        Map<String, Match> chosen = new HashMap<>();
        for (VaultCredential candidate : all) {
            if (!includeSystem && candidate.credential().getScope() == CredentialsScope.SYSTEM) {
                continue;
            }
            int length = matchLength(candidate.folders(), contextPath);
            if (length != NOT_VISIBLE) {
                chosen.merge(candidate.credential().getId(), new Match(length, candidate), FolderScope::moreSpecific);
            }
        }
        return chosen.entrySet().stream()
                .collect(Collectors.toMap(Map.Entry::getKey, entry -> entry.getValue().credential().credential()));
    }

    /**
     * @param contextPath see {@link #contextPath(ModelObject)}
     * @return whether a secret with these tags is visible in the context, {@code false} if its {@value #TAG} tag is invalid
     */
    public static boolean visibleTo(@CheckForNull Map<String, String> tags, @CheckForNull String contextPath) {
        List<String> folders;
        try {
            folders = foldersOf(tags == null ? Map.of() : tags, CredentialsScope.GLOBAL);
        } catch (IllegalArgumentException e) {
            return false;
        }
        return matchLength(folders, contextPath) != NOT_VISIBLE;
    }

    /**
     * Logs each pair of tagged secrets that provide the same credential ID at the same folder level, see
     * {@link #tieWinner}. Meant to run once per load, as lookups resolve ties without a warning.
     */
    public static void warnAboutTies(@NonNull List<VaultCredential> all) {
        for (int i = 0; i < all.size(); i++) {
            VaultCredential a = all.get(i);
            for (VaultCredential b : all.subList(i + 1, all.size())) {
                if (a.credential().getId().equals(b.credential().getId()) && sharesFolder(a.folders(), b.folders())) {
                    VaultCredential winner = tieWinner(a, b);
                    VaultCredential loser = winner == a ? b : a;
                    LOG.log(Level.WARNING, "Secrets {0} and {1} both provide credential ID {2} at the same folder level, using {0}",
                            new Object[] {winner.secretName(), loser.secretName(), winner.credential().getId()});
                }
            }
        }
    }

    private static boolean sharesFolder(List<String> a, List<String> b) {
        return a.stream().anyMatch(b::contains);
    }

    /**
     * For untagged secrets the last listed secret wins. For tagged secrets the lowest secret name wins, so the
     * result does not depend on the listing order.
     */
    private static VaultCredential tieWinner(VaultCredential earlier, VaultCredential later) {
        if (earlier.folders().isEmpty() && later.folders().isEmpty()) {
            return later;
        }
        return earlier.secretName().compareTo(later.secretName()) <= 0 ? earlier : later;
    }

    private static int matchLength(List<String> folders, @CheckForNull String contextPath) {
        if (folders.isEmpty()) {
            return 0;
        }
        int longest = NOT_VISIBLE;
        if (contextPath != null) {
            for (String folder : folders) {
                if (contextPath.equals(folder) || contextPath.startsWith(folder + "/")) {
                    longest = Math.max(longest, folder.length());
                }
            }
        }
        return longest;
    }

    /**
     * @param a the match from earlier in the list, as {@link Map#merge} passes the existing value first
     */
    private static Match moreSpecific(Match a, Match b) {
        if (a.length() != b.length()) {
            return a.length() > b.length() ? a : b;
        }
        return tieWinner(a.credential(), b.credential()) == a.credential() ? a : b;
    }

    private record Match(int length, VaultCredential credential) {
    }
}
