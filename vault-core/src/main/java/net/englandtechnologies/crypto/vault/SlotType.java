package net.englandtechnologies.crypto.vault;

/**
 * What kind of secret a key slot is opened with. Only {@link #PASSWORD} can be opened by this
 * version. The others are reserved so that adding recovery or a device secret later is one more
 * slot, not a format change.
 */
public enum SlotType {
    PASSWORD(1),
    RECOVERY(2),
    DEVICE(3);

    private final int code;

    SlotType(int code) {
        this.code = code;
    }

    /**
     * @return the number stored in the slot record and bound into its AAD
     */
    public int code() {
        return code;
    }

    /**
     * @param code a stored code
     * @return the type
     * @throws VaultException (UNSUPPORTED) if the code is not known to this version
     */
    public static SlotType fromCode(int code) {
        for (SlotType type : values()) {
            if (type.code == code) {
                return type;
            }
        }
        throw new VaultException(VaultException.Kind.UNSUPPORTED, "Unknown key slot type " + code + ". A newer version may be needed.");
    }
}
